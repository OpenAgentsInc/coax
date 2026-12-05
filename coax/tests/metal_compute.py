#!/usr/bin/env python3
# Firm reason: 2 (independent compiler, ABI, diagnostic and native/Wasm-effect oracles; no product implementation)
"""coax metal-compute: the CUDA compute subset's admission spelled for Metal,
the Metal-only refusals (f64 is float-float there), the kernel entry layout,
and (on macOS with the Metal toolchain) that the generated Metal Shading
Language compiles with fast math off. No GPU is needed; the Apple GPU runs
are psionic/tests/run_metal_kernels.sh."""
import os, shutil, subprocess, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from cuda import APPLE, COMPILER, GROUP, GROUP_REFUSALS, KERNEL, MMA, REFUSALS, WARP, WARP_REFUSALS

# The Apple matrix primitives in a group kernel of 128 threads: simdgroup
# tiles through threadgroup memory, and a Metal 4 tensor-op tile.
SIMDGROUP='#load "'+APPLE+'''";
sg :: (item:int,x:[]f32,out:[]f32) #export_c #effects(all) {
    a:[2048]f32;b:[1024]f32;acc:[2048]f32;
    for thread:0..<128 {
        for i:0..<16 {a[thread+128*i]=x[thread+128*i];}
        for i:0..<8 {b[thread+128*i]=x[thread+128*i];}
    }
    am_sg_mma_64x32x32(acc[..],a[..],b[..]);
    am_sg_spill_64x32(acc[..],a[..]);
    for thread:0..<128 {for i:0..<16 {out[item*2048+thread+128*i]=a[thread+128*i];}}
}
tensor :: (item:int,rows:int,cols:int,tokens:int,w:[]u32,x:[]f32,out:[]f32) #export_c #effects(all) {
    am_matmul_bf16(128,16,64,rows,cols,tokens,item*64,0,w,x,out);
}
'''
# A store whose value calls a function places its target first (spec 7.3):
# the pointer to a threadgroup array element is a threadgroup pointer.
GROUP_PLACE='''tw :: (x:f32)->f32 {return x*2;}
k :: (item:int,n:int,x:[]f32,out:[]f32) #export_c #effects(all) {
    s:[1024]f32;red:[8]f32;
    for thread:0..<128 {for t:0..<8 {s[thread+128*t]=x[item*1024+thread+128*t];}}
    for thread:0..<128 {if thread<8 {red[thread]=s[thread];}}
    for thread:0..<128 {for t:0..<8 {s[thread+128*t]=ifx thread<n && t<n then tw(s[thread+128*t]-red[t]) else 0;}}
    for thread:0..<128 {out[item*128+thread]=s[1023-thread];}
}
'''
# An f64 threadgroup array: its float-float elements are zeroed as pairs.
GROUP_F64='''k :: (item:int,x:[]f32,out:[]f64) #export_c #effects(all) {
    s:[128]f64;
    for thread:0..<128 {s[thread]=cast(f64) x[item*128+thread];}
    for thread:0..<128 {out[item*128+thread]=s[127-thread]*2;}
}
'''
# Intervals for the 32-bit body: a product of the item, increments under a
# bounded loop, a product of two parameters, and a local that doubles in a loop.
NARROW='''nk :: (item:int,n:int,big:int,x:[]f32,out:[]f32) #export_c #effects(all) {
    i:=item*4;s:=0;
    for j:0..<4 {s+=1;if i+j<n {out[i+j]=x[i+j]*2;}}
    k:=big*big;w:=0;
    for j:0..<n {w=w*2+1;}
    d:=n-8;q:=item%d;
    out[item]+=cast(f32) (s+w+q)+cast(f32) k;
}
'''
def apple(body,arrays='a:[2048]f32;b:[1024]f32;acc:[2048]f32;'):
    return '#load "'+APPLE+'";\nk :: (item:int,w:[]u32,x:[]f32,out:[]f32) #export_c #effects(all) {'+arrays+body+'}'
APPLE_REFUSALS=[
    ('an Apple matrix primitive with the wrong arguments or outside a group kernel\'s shared code',apple('for thread:0..<128 {a[thread]=1;b[thread]=1;}am_sg_mma_64x32x32(acc[..],b[..],b[..]);','a:[2048]f32;b:[2048]f32;acc:[2048]f32;')),
    ('a group kernel whose thread loops and group primitives disagree on its size, or that has lane loops or the MMA primitive',apple('for thread:0..<64 {a[thread]=1;b[thread]=1;}am_sg_mma_64x32x32(acc[..],a[..],b[..]);')),
    ('an Apple matrix primitive with the wrong arguments or outside a group kernel\'s shared code',apple('for thread:0..<128 {a[thread]=1;am_matmul_bf16(128,16,64,64,32,16,0,0,w,x,out);}','a:[2048]f32;')),
    ('an Apple matrix primitive with the wrong arguments or outside a group kernel\'s shared code',apple('am_matmul_bf16(128,24,64,64,32,16,0,0,w,x,out);','')),
    ('an Apple matrix primitive with the wrong arguments or outside a group kernel\'s shared code',apple('t:=16;am_matmul_bf16(128,t,64,64,32,16,0,0,w,x,out);','')),
    ('a matrix accumulator used other than by Apple matrix primitives',apple('for thread:0..<128 {a[thread]=1;b[thread]=1;}am_sg_mma_64x32x32(acc[..],a[..],b[..]);for thread:0..<128 {out[thread]=acc[thread];}')),
    ('a group kernel whose thread loops and group primitives disagree on its size, or that has lane loops or the MMA primitive',apple('for thread:0..<64 {out[thread]=1;}am_matmul_bf16(128,16,64,64,32,16,0,0,w,x,out);','')),
]
METAL_REFUSALS=[
    ('an f64 bit pattern','k :: (item:int,out:[]u64) #export_c #effects(all) {x:f64=1;out[item]=f64_bits(x);}'),
    ('this f64 operation','k :: (item:int,out:[]f64) #export_c #effects(all) {x:f64=1;out[item]=sin(x);}'),
    ('this f64 operation','k :: (item:int,out:[]int) #export_c #effects(all) {x:f64=1.5;out[item]=cast(int)x;}'),
    ('a view of a register array','f :: (v:[]f32)->f32 {return v[0];}\nk :: (item:int,out:[]f32) #export_c #effects(all) {a:[4]f32;out[item]=f(a[..]);}'),
]

def metal_toolchain():
    if sys.platform!='darwin' or not shutil.which('xcrun'):return False
    return subprocess.run(['xcrun','-sdk','macosx','-f','metal'],capture_output=True).returncode==0

class MetalCompute(unittest.TestCase):
    def run_metal(self,source,*flags):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'k.coax';p.write_text(source)
            return subprocess.run([str(COMPILER),'metal-compute',str(p),*flags],capture_output=True,text=True)
    def test_cuda_refusals_hold_for_metal(self):
        for reason,source in REFUSALS+WARP_REFUSALS+GROUP_REFUSALS:
            with self.subTest(reason=reason,source=source[:60]):
                r=self.run_metal(source)
                self.assertNotEqual(r.returncode,0)
                self.assertIn('error[E0702]',r.stderr)
                self.assertIn(reason+' is outside the Metal compute subset',r.stderr)
                self.assertEqual(r.stdout,'')
    def test_metal_only_refusals(self):
        for reason,source in METAL_REFUSALS+APPLE_REFUSALS:
            with self.subTest(reason=reason,source=source):
                r=self.run_metal(source)
                self.assertNotEqual(r.returncode,0)
                self.assertIn('error[E0702]',r.stderr)
                self.assertIn(reason+' is outside the Metal compute subset',r.stderr)
                with tempfile.TemporaryDirectory() as d:  # the same source is still a C library
                    p=Path(d)/'k.coax';p.write_text(source)
                    self.assertEqual(subprocess.run([str(COMPILER),'c',str(p),'--library'],capture_output=True,text=True).returncode,0)
    def test_a_module_needs_a_kernel(self):
        r=self.run_metal('f :: (x:f32)->f32 {return x;}')
        self.assertNotEqual(r.returncode,0);self.assertIn('error[E0703]',r.stderr)
    def test_kernel_entry_layout(self):
        for flags in ([],['--release']):
            r=self.run_metal(KERNEL,*flags);self.assertEqual(r.returncode,0,r.stderr)
            out=r.stdout
            self.assertIn('#pragma METAL fp math_mode(safe)',out)
            self.assertIn('struct coax_args_scale {\n  int64_t coax_items;',out)
            self.assertIn('kernel void scale(constant coax_args_scale &coax_a [[buffer(0)]], device atomic_uint *coax_errors [[buffer(1)]],',out)
            self.assertIn('if (coax_item >= coax_a.coax_items) return;',out)
            self.assertIn('uint coax_err[2] = {0, 0};',out)
            self.assertIn('static inline float coax_p_twice(float l_x, uint coax_lane, thread uint *coax_err)',out)
            self.assertNotIn('coax_p_label',out)  # reached only from a check
            self.assertNotIn('__trap',out)
    def test_warp_kernels_use_the_simdgroup(self):
        r=self.run_metal(WARP,'--release');self.assertEqual(r.returncode,0,r.stderr)
        out=r.stdout
        self.assertIn('int64_t coax_item = (int64_t)(coax_gid >> 5);',out)
        self.assertIn('coax_mma_bf16_16x8x16(l_fa, l_fb, l_fc, coax_lane, coax_mc);',out);self.assertIn('coax_mma_cache coax_mc = {};',out)
        self.assertIn('simd_shuffle',out)
        self.assertNotIn('coax_p_cu_mma',out)
    def test_group_kernels_use_threadgroup_memory_and_barriers(self):
        r=self.run_metal(GROUP,'--release');self.assertEqual(r.returncode,0,r.stderr)
        out=r.stdout
        self.assertIn('threadgroup coax_a256_f32 coax_tg_l_shared;',out);self.assertIn('threadgroup coax_a256_f32 &l_shared = *coax_tg_l_shared;',out)
        self.assertIn('float l_own[2] = {};',out);self.assertNotIn('coax_tg_l_own',out)
        self.assertIn('uint coax_tid [[thread_index_in_threadgroup]], uint coax_tpg [[threads_per_threadgroup]]',out)
        self.assertIn('if (coax_tpg != 128u)',out);self.assertIn('int64_t coax_item = (int64_t)coax_tgid;',out)
        self.assertGreaterEqual(out.count('threadgroup_barrier(mem_flags::mem_threadgroup);'),5)
    def test_a_place_in_threadgroup_memory_is_a_threadgroup_pointer(self):
        for flags in ([],['--release']):
            r=self.run_metal(GROUP_PLACE,*flags);self.assertEqual(r.returncode,0,r.stderr)
            self.assertRegex(r.stdout,r'threadgroup float \* coax_t\d+;')
            self.assertNotRegex(r.stdout,r'\bthread float \* coax_t\d+;')
    def test_an_f64_threadgroup_array_is_zeroed_as_pairs(self):
        r=self.run_metal(GROUP_F64);self.assertEqual(r.returncode,0,r.stderr)
        self.assertIn('.e[coax_z] = coax_ff_make(0.0f, 0.0f);',r.stdout)
        self.assertNotIn('.e[coax_z] = 0;',r.stdout)
    def test_an_uninitialized_threadgroup_array_is_not_zeroed(self):
        # `---`: the kernel writes each element before reading it, so the
        # group skips the zeroing loop and its barrier
        src=GROUP.replace('shared:[256]f32;','shared:[256]f32=---;')
        for flags in ([],['--release']):
            r=self.run_metal(src,*flags);self.assertEqual(r.returncode,0,r.stderr)
            self.assertNotIn('l_shared.e[coax_z] = 0;',r.stdout)
            r=self.run_metal(GROUP,*flags);self.assertEqual(r.returncode,0,r.stderr)
            self.assertIn('l_shared.e[coax_z] = 0;',r.stdout)
    def test_apple_primitives_lower_to_matrix_units(self):
        r=self.run_metal(SIMDGROUP,'--release');self.assertEqual(r.returncode,0,r.stderr)
        out=r.stdout
        self.assertIn('simdgroup_float8x8 l_acc[8];',out);self.assertIn('coax_am_sg_mma(l_acc, l_a.e, l_b.e, coax_lane)',out)
        self.assertIn('coax_am_sg_spill(l_acc, l_a.e, coax_lane)',out);self.assertIn('simdgroup_multiply_accumulate',out)
        self.assertIn('coax_am_matmul<16, 64, 4>(',out);self.assertIn('matmul2d_descriptor(TM, TN',out)
        self.assertNotIn('coax_p_am_',out)  # the bodies are the CPU meaning only
    def test_f64_is_float_float(self):
        r=self.run_metal('k :: (item:int,x:[]f64,out:[]f64) #export_c #effects(all) {out[item]=exp(x[item])*2+log(x[item]);}')
        self.assertEqual(r.returncode,0,r.stderr)
        self.assertIn('coax_ff_exp(',r.stdout);self.assertIn('coax_ff_log(',r.stdout)
        self.assertIn('typedef struct { device coax_ff *data; int64_t count; } coax_v_f64;',r.stdout)
    def test_a_kernel_has_a_32_bit_body_behind_its_bounds(self):
        r=self.run_metal(NARROW,'--release');self.assertEqual(r.returncode,0,r.stderr)
        out=r.stdout
        def body(name):  # the definition, not the prototype
            at=out.index('static inline void '+name+'(int64_t l_item, int64_t l_n, int64_t l_big, coax_v_f32 l_x, coax_v_f32 l_out, uint coax_lane, thread uint *coax_err) {')
            return out[at:out.index('\n}\n',at)]
        n32,wide=body('coax_k_nk_n32'),body('coax_k_nk')
        self.assertIn('uint32_t l_i = ',n32)  # item * 4 fits unsigned 32-bit under NARROW_BOUND = 2^30
        self.assertIn('int32_t l_s = ',n32)  # four increments of 1 from 0
        self.assertIn('l_s = (int32_t)(l_s) + (int32_t)(',n32)  # and its update is 32-bit
        self.assertIn('int32_t l_q = coax_mod32(',n32)  # a divisor of either sign keeps its check
        self.assertIn('int64_t l_k = ',n32)  # big * big may not
        self.assertIn('int64_t l_w = ',n32)  # doubles without a bound
        self.assertIn('coax_elem32_v_f32(l_out, ',n32)
        self.assertNotIn('int32_t',wide)  # the 64-bit body stays as it was
        entry=out[out.index('kernel void nk('):]
        self.assertIn('if (coax_a.coax_items <= 1073741824 && coax_a.l_n >= 0 && coax_a.l_n <= 1073741824',entry)
        self.assertIn('coax_a.l_out.count <= 2147483647) coax_k_nk_n32(coax_item',entry)
        self.assertNotIn('coax_a.l_big >=',entry)  # nothing narrow relied on it
        self.assertIn('else coax_k_nk(coax_item',entry)
    def test_fast_contract_math_profile_and_authority_exclusion(self):
        fast_src='''k :: (item:int,a:f32,b:f32,x:[]f32,out:[]f32) #export_c #effects(all) {
    v:=x[item];
    out[item]=exp(v)+sqrt(v)*a+b;
}
'''
        r_rel=self.run_metal(fast_src,'--release');self.assertEqual(r_rel.returncode,0,r_rel.stderr)
        out=r_rel.stdout
        self.assertIn('#define COAX_METAL_FAST_MATH 1',out)
        self.assertIn('#ifdef COAX_METAL_FAST_MATH\n#pragma METAL fp contract(fast)\n#else\n#pragma METAL fp contract(off)\n#endif',out)
        self.assertIn('#pragma METAL fp contract(off)\nstruct coax_ff {',out)
        at=out.rindex('static inline void coax_k_k_n32(')
        kbody=out[at:out.index('\n}\n',at)]
        self.assertIn('exp(',kbody);self.assertIn('sqrt(',kbody)
        self.assertNotIn('precise::exp',kbody);self.assertNotIn('precise::sqrt',kbody)
        r_dbg=self.run_metal(fast_src);self.assertEqual(r_dbg.returncode,0,r_dbg.stderr)
        self.assertNotIn('#define COAX_METAL_FAST_MATH 1',r_dbg.stdout)
        auth_src='''#authority;
ak :: (item:int,x:[]f32,out:[]f32) #export_c #effects(all) {
    v:=x[item];
    out[item]=exp(v)+sqrt(v);
}
#test "ak" {
    x:=[1]f32.[1.0f32];o:[1]f32;
    ak(0,x[..],o[..]);
    #assert o[0]>3.7f32;
}
'''
        r_auth=self.run_metal(auth_src,'--release');self.assertEqual(r_auth.returncode,0,r_auth.stderr)
        aout=r_auth.stdout
        self.assertNotIn('#define COAX_METAL_FAST_MATH 1',aout)
        aat=aout.rindex('static inline void coax_k_ak_n32(')
        abody=aout[aat:aout.index('\n}\n',aat)]
        self.assertIn('precise::exp(',abody);self.assertIn('precise::sqrt(',abody)
        self.assertIn('#pragma METAL fp contract(off)\nstatic inline void coax_k_ak(',aout)
        if metal_toolchain():
            for s_code in (out,r_dbg.stdout,aout):
                with tempfile.TemporaryDirectory() as d:
                    p=Path(d)/'m.metal';p.write_text(s_code)
                    c=subprocess.run(['xcrun','-sdk','macosx','metal','-std=metal3.1','-fno-fast-math','-Werror','-c',str(p),'-o',str(Path(d)/'m.air')],capture_output=True,text=True)
                    self.assertEqual(c.returncode,0,c.stderr)
    def test_metal_intrinsics_restrict_versioned_for_and_qk_matmul(self):
        src='#load "'+MMA+'";\n#load "'+APPLE+'";\n'+'''
qk_proj :: (item:int,rows:int,cols:int,tokens:int,wq4:[]u16,wq6:[]u16,x:[]u16,src4:[]u32,out:[]f32) #export_c #effects(all) {
    tg:[2048]u16=---;
    am_matmul_q4k_bf16(128,16,32,rows,cols,tokens,item*32,0,wq4,x,out,tg[..]);
    am_matmul_q6k_bf16(128,16,32,rows,cols,tokens,item*32,0,wq6,x,out,tg[..]);
    fa:[512]u32;fb:[256]u32;fc:[512]f32;
    for thread:0..<128 {
        q:[4]u32;lo:[1]f32;hi:[1]f32;
        for k:0..<2 {
            am_load_u32x4(src4,item*256+thread*2+k,q[..]);
            fa[thread*4+k*2]=q[0];fa[thread*4+k*2+1]=q[1];
            fb[thread*2+k]=q[2];
        }
        q_cs:[4]u32;q_last:[4]u32;
        cu_ldg_cs_u32x4(src4,item*256+thread*2,q_cs[..]);
        cu_ldg_last_u32x4(src4,item*256+thread*2+1,q_last[..]);
        for j:0..<4 {fc[thread*4+j]=0;}
        cu_mma_bf16_16x8x16(fa[..],fb[..],fc[..]);
        cu_f16_pair_to_f32(q[3],lo[..],hi[..]);
        acc:=cu_dp4a(q[0],q[1],cast,trunc(s32)(q_cs[0]^q_last[0]));
        v:=fc[thread*4]+cu_shfl_xor_f32(lo[0]+hi[0]+cu_f16_to_f32(q[2])+f32(acc),1);
        out[item*128+thread]+=v;
    }
}
'''
        r=self.run_metal(src,'--release');self.assertEqual(r.returncode,0,r.stderr)
        out=r.stdout
        self.assertIn('coax_am_matmul_q4k_bf16<16, 32, 4>(',out)
        self.assertIn('coax_am_matmul_q6k_bf16<16, 32, 4>(',out)
        self.assertIn('device const uint32_t * __restrict__ coax_ro_l_src4 = l_src4.data;',out)
        self.assertNotIn('coax_ro_l_out',out)
        self.assertIn('typedef struct { int64_t lo, hi; } coax_iv;',out)
        self.assertGreaterEqual(out.count('coax_am_load_u32x4(coax_ro_l_src4, '),4)
        self.assertNotIn('coax_p_cu_ldg_',out)
        qkat=out.rindex('static inline void coax_k_qk_proj_n32(')
        self.assertEqual(out[qkat:out.index('\n}\n',qkat)].count('threadgroup_barrier(mem_flags::mem_threadgroup);'),2)
        if metal_toolchain():
            with tempfile.TemporaryDirectory() as d:
                p=Path(d)/'qk.metal';p.write_text(out)
                c=subprocess.run(['xcrun','-sdk','macosx','metal','-std=metal4.0','-fno-fast-math','-Werror','-c',str(p),'-o',str(Path(d)/'qk.air')],capture_output=True,text=True)
                self.assertEqual(c.returncode,0,c.stderr)
    def test_phase6_dot_s8x4_simd_xor_tm8_and_qs4_matmul(self):
        src='#load "'+APPLE+'";\n'+'''
p6_k :: (item:int,rows:int,cols:int,tokens:int,wbf:[]u32,ws4:[]u32,ws6:[]u32,xf:[]f32,xb:[]u16,qa:[]u32,qb:[]u32,out:[]f32) #export_c #effects(all) {
    tg:[2048]u16=---;
    am_matmul_bf16(128,8,32,rows,cols,tokens,item*32,0,wbf,xf,out);
    am_matmul_q4s4_bf16(128,8,32,rows,cols,tokens,item*32,0,ws4,xb,out,tg[..]);
    am_matmul_q6s4_bf16(128,8,32,rows,cols,tokens,item*32,0,ws6,xb,out,tg[..]);
    for thread:0..<128 {
        q:[4]u32;
        idx:=item*2+thread;
        am_load_u32x4(ws4,idx,q[..]);
        acc:=am_dot_s8x4(qa[idx],qb[idx],cast,trunc(s32)q[0]);
        acc=am_simd_xor_s32(acc,1);
        vf:=am_simd_xor_f32(f32(acc)+f32(ws6[idx]&15),2);
        out[idx]+=vf;
    }
}
'''
        r=self.run_metal(src,'--release');self.assertEqual(r.returncode,0,r.stderr)
        out=r.stdout
        self.assertIn('coax_am_matmul<8, 32, 4>(',out)
        self.assertIn('coax_am_matmul_q4s4_bf16<8, 32, 4>(',out)
        self.assertIn('coax_am_matmul_q6s4_bf16<8, 32, 4>(',out)
        self.assertIn('coax_am_dot_s8x4(',out)
        self.assertIn('simd_shuffle_xor(',out)
        self.assertNotIn('coax_p_am_',out)
        p6at=out.rindex('static inline void coax_k_p6_k_n32(')
        n32_body=out[p6at:out.index('\n}\n',p6at)]
        self.assertIn('uint32_t l_idx = ',n32_body)
        self.assertIn('coax_index32(',n32_body)
        self.assertIn('coax_elem32_v_f32(l_out, ',n32_body)
        self.assertIn('device const uint32_t * __restrict__ coax_ro_l_ws4 = l_ws4.data;',n32_body)
        self.assertIn('device const uint32_t * __restrict__ coax_ro_l_ws6 = l_ws6.data;',n32_body)
        self.assertIn('device const uint32_t * __restrict__ coax_ro_l_qa = l_qa.data;',n32_body)
        if metal_toolchain():
            with tempfile.TemporaryDirectory() as d:
                p=Path(d)/'p6.metal';p.write_text(out)
                for std in ('metal4.0','metal3.1'):
                    cs=subprocess.run(['xcrun','-sdk','macosx','metal','-std='+std,'-fsyntax-only',str(p)],capture_output=True,text=True)
                    self.assertEqual(cs.returncode,0,cs.stderr)
                    cc=subprocess.run(['xcrun','-sdk','macosx','metal','-std='+std,'-fno-fast-math','-Werror','-c',str(p),'-o',str(Path(d)/(std+'.air'))],capture_output=True,text=True)
                    self.assertEqual(cc.returncode,0,cc.stderr)
                ir=subprocess.run(['xcrun','-sdk','macosx','metal','-std=metal4.0','-S','-emit-llvm',str(p),'-o','-'],capture_output=True,text=True)
                self.assertEqual(ir.returncode,0,ir.stderr)
                self.assertNotIn('sdiv i64',ir.stdout)
                self.assertNotIn('udiv i64',ir.stdout)
                self.assertNotIn('srem i64',ir.stdout)
                self.assertNotIn('urem i64',ir.stdout)
    def test_generated_metal_compiles(self):
        if not metal_toolchain():self.skipTest('no Metal toolchain')
        for source,flags,std in ((KERNEL,[],'metal3.1'),(KERNEL,['--release'],'metal3.1'),(WARP,['--release'],'metal3.1'),(GROUP,[],'metal3.1'),
                                 (GROUP,['--release'],'metal3.1'),(GROUP_PLACE,[],'metal3.1'),(GROUP_PLACE,['--release'],'metal3.1'),(GROUP_F64,[],'metal3.1'),(SIMDGROUP,[],'metal4.0'),(SIMDGROUP,['--release'],'metal4.0'),(NARROW,['--release'],'metal3.1'),(NARROW,[],'metal3.1'),(GROUP.replace('shared:[256]f32;','shared:[256]f32=---;'),[],'metal3.1')):
            r=self.run_metal(source,*flags);self.assertEqual(r.returncode,0,r.stderr)
            with tempfile.TemporaryDirectory() as d:
                p=Path(d)/'k.metal';p.write_text(r.stdout)
                c=subprocess.run(['xcrun','-sdk','macosx','metal','-std='+std,'-fno-fast-math','-Werror','-c',str(p),'-o',str(Path(d)/'k.air')],capture_output=True,text=True)
                self.assertEqual(c.returncode,0,c.stderr)

if __name__=='__main__':unittest.main()
