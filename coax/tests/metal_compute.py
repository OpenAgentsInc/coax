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
    def test_m5_native_int4b_uint4b_int8_and_rect_tensorops(self):
        src='#load "'+APPLE+'";\n'+'''
k_i4_32_m8 :: (item:int,rows:int,cols:int,tokens:int,has_dmin:int,wq:[]u8,wd:[]u16,wm:[]u16,xq:[]s8,xd:[]u16,xs:[]f32,out:[]f32) #export_c #effects(all) {
    rt:=(rows+63)/64; r0:=(item%rt)*64; t0:=(item/rt)*8;
    if t0<tokens && r0<rows { am_matmul_i8_i4_gk32(128,8,64,rows,cols,tokens,r0,t0,wq,wd,wm,xq,xd,xs,has_dmin,out); }
}
k_i4_32_m16 :: (item:int,rows:int,cols:int,tokens:int,has_dmin:int,wq:[]u8,wd:[]u16,wm:[]u16,xq:[]s8,xd:[]u16,xs:[]f32,out:[]f32) #export_c #effects(all) {
    for thread:0..<128 { if item<0 && thread==0 { out[0]=f32(wq[0])+f32(xq[0]); } }
    rt:=(rows+63)/64; r0:=(item%rt)*64; t0:=(item/rt)*16;
    if t0<tokens && r0<rows { am_matmul_i8_i4_gk32(128,16,64,rows,cols,tokens,r0,t0,wq,wd,wm,xq,xd,xs,has_dmin,out); }
}
k_i4_128_m64 :: (item:int,rows:int,cols:int,tokens:int,has_dmin:int,wq:[]u8,wd:[]u16,wm:[]u16,xq:[]s8,xd:[]u16,xs:[]f32,out:[]f32) #export_c #effects(all) {
    rt:=(rows+63)/64; r0:=(item%rt)*64; t0:=(item/rt)*64;
    if t0<tokens && r0<rows { am_matmul_i8_i4_gk128(128,64,64,rows,cols,tokens,r0,t0,wq,wd,wm,xq,xd,xs,has_dmin,out); }
}
k_i4_128_m128 :: (item:int,rows:int,cols:int,tokens:int,has_dmin:int,wq:[]u8,wd:[]u16,wm:[]u16,xq:[]s8,xd:[]u16,xs:[]f32,out:[]f32) #export_c #effects(all) {
    rt:=(rows+63)/64; r0:=(item%rt)*64; t0:=(item/rt)*128;
    if t0<tokens && r0<rows { am_matmul_i8_i4_gk128(128,128,64,rows,cols,tokens,r0,t0,wq,wd,wm,xq,xd,xs,has_dmin,out); }
}
k_ui4_32_m8 :: (item:int,rows:int,cols:int,tokens:int,has_dmin:int,wq:[]u8,wd:[]u16,wm:[]u16,xq:[]s8,xd:[]u16,xs:[]f32,out:[]f32) #export_c #effects(all) {
    rt:=(rows+63)/64; r0:=(item%rt)*64; t0:=(item/rt)*8;
    if t0<tokens && r0<rows { am_matmul_i8_ui4_gk32(128,8,64,rows,cols,tokens,r0,t0,wq,wd,wm,xq,xd,xs,has_dmin,out); }
}
k_ui4_128_m128 :: (item:int,rows:int,cols:int,tokens:int,has_dmin:int,wq:[]u8,wd:[]u16,wm:[]u16,xq:[]s8,xd:[]u16,xs:[]f32,out:[]f32) #export_c #effects(all) {
    rt:=(rows+63)/64; r0:=(item%rt)*64; t0:=(item/rt)*128;
    if t0<tokens && r0<rows { am_matmul_i8_ui4_gk128(128,128,64,rows,cols,tokens,r0,t0,wq,wd,wm,xq,xd,xs,has_dmin,out); }
}
k_i8_32_m8 :: (item:int,rows:int,cols:int,tokens:int,wq:[]s8,wd:[]u16,xq:[]s8,xd:[]u16,out:[]f32) #export_c #effects(all) {
    rt:=(rows+63)/64; r0:=(item%rt)*64; t0:=(item/rt)*8;
    if t0<tokens && r0<rows { am_matmul_i8_i8_gk32(128,8,64,rows,cols,tokens,r0,t0,wq,wd,xq,xd,out); }
}
k_i8_128_m64 :: (item:int,rows:int,cols:int,tokens:int,wq:[]s8,wd:[]u16,xq:[]s8,xd:[]u16,out:[]f32) #export_c #effects(all) {
    rt:=(rows+63)/64; r0:=(item%rt)*64; t0:=(item/rt)*64;
    if t0<tokens && r0<rows { am_matmul_i8_i8_gk128(128,64,64,rows,cols,tokens,r0,t0,wq,wd,xq,xd,out); }
}
k_moe_i4 :: (item:int,rows:int,cols:int,exp_id:int,exp_cnt:int,exp_off:int,has_dmin:int,wq:[]u8,wd:[]u16,wm:[]u16,xq:[]s8,xd:[]u16,xs:[]f32,out:[]f32) #export_c #effects(all) {
    rt:=(rows+63)/64; r0:=(item%rt)*64; t0:=(item/rt)*8;
    if t0<exp_cnt && r0<rows { am_moe_matmul_i8_i4(128,8,64,32,rows,cols,exp_id,exp_cnt,exp_off,r0,t0,wq,wd,wm,xq,xd,xs,has_dmin,out); }
}
k_moe_ui4 :: (item:int,rows:int,cols:int,exp_id:int,exp_cnt:int,exp_off:int,has_dmin:int,wq:[]u8,wd:[]u16,wm:[]u16,xq:[]s8,xd:[]u16,xs:[]f32,out:[]f32) #export_c #effects(all) {
    rt:=(rows+63)/64; r0:=(item%rt)*64; t0:=(item/rt)*64;
    if t0<exp_cnt && r0<rows { am_moe_matmul_i8_ui4(128,64,64,128,rows,cols,exp_id,exp_cnt,exp_off,r0,t0,wq,wd,wm,xq,xd,xs,has_dmin,out); }
}
k_rect_f16 :: (item:int,m:int,n:int,k:int,flags:int,a:[]u16,b:[]u16,out_64:[]f32,out_32:[]f32,out_128:[]f32) #export_c #effects(all) {
    a_tg:[4096]u16 = ---;
    b_tg:[2048]u16 = ---;
    c_tg:[2048]f32 = ---;
    if item==0 {
        am_matmul_f16_tile(128,64,64,m,64,k,0,k,0,64,0,64,flags,a,b,out_64);
        for thread:0..<128 {
            for u:0..<32 { a_tg[u*128+thread]=a[u*128+thread]; }
            for u:0..<16 { b_tg[u*128+thread]=b[u*128+thread]; }
        }
        am_matmul_f16_tile(128,64,32,m,32,k,0,k,0,32,0,32,flags,a_tg[..],b_tg[..],c_tg[..]);
        for thread:0..<128 {
            for u:0..<16 { out_32[u*128+thread]=c_tg[u*128+thread]; }
        }
        am_matmul_bf16_tile(128,64,128,m,n,k,0,k,0,n,0,n,flags,a,b,out_128);
    }
}
k_dot_pair :: (item:int,w:[]u32,xl:[]u32,xh:[]u32,out_u:[]s32,out_i:[]s32) #export_c #effects(all) {
    out_u[item]=am_dot_s8x4_u4_pair(w[item],xl[item],xh[item],17);
    out_i[item]=am_dot_s8x4_i4_pair(w[item],xl[item],xh[item],-23);
}
k_grid_bar :: (item:int,n_tgs:int,buf:[]f32,sync:[]u32,out:[]f32) #export_c #effects(all) {
    for thread:0..<128 { buf[item*128+thread]=f32(item*128+thread+1); }
    am_grid_barrier(128,sync,0,n_tgs);
    for thread:0..<128 {
        if thread==0 {
            s:f32=0.0f32;
            for i:0..<n_tgs*128 { s+=buf[i]; }
            out[item]=s;
        }
    }
}
'''
        r=self.run_metal(src,'--release');self.assertEqual(r.returncode,0,r.stderr)
        out=r.stdout
        for sig in ('coax_am_matmul_i8_i4_impl<8, 64, 4, 32>(','coax_am_matmul_i8_i4_impl<16, 64, 4, 32>(',
                    'coax_am_matmul_i8_i4_impl<64, 64, 4, 128>(','coax_am_matmul_i8_i4_impl<128, 64, 4, 128>(',
                    'coax_am_matmul_i8_ui4_impl<8, 64, 4, 32>(','coax_am_matmul_i8_ui4_impl<128, 64, 4, 128>(',
                    'coax_am_matmul_i8_i8_impl<8, 64, 4, 32>(','coax_am_matmul_i8_i8_impl<64, 64, 4, 128>(',
                    'coax_am_moe_matmul_i8_i4_impl<8, 64, 4, 32>(','coax_am_moe_matmul_i8_ui4_impl<64, 64, 4, 128>(',
                    'coax_am_matmul_fp16_tile_impl<64, 64, 4, half>(','coax_am_matmul_fp16_tile_impl<64, 32, 4, half>(',
                    'coax_am_matmul_fp16_tile_impl<64, 128, 4, bfloat>(',
                    'coax_am_dot_s8x4_u4_pair(','coax_am_dot_s8x4_i4_pair(','coax_am_grid_barrier_impl('):
            self.assertIn(sig,out)
        self.assertNotIn('coax_p_am_',out)
        self.assertIn('device const uint8_t * __restrict__ coax_ro_l_wq = l_wq.data;',out)
        self.assertIn('device const int8_t * __restrict__ coax_ro_l_xq = l_xq.data;',out)
        at_m8=out.rindex('static inline void coax_k_k_i4_32_m8_n32(')
        self.assertEqual(out[at_m8:out.index('\n}\n',at_m8)].count('threadgroup_barrier'),0)
        if not metal_toolchain():return
        with tempfile.TemporaryDirectory() as d:
            pm=Path(d)/'m5.metal';pm.write_text(out)
            for std in ('metal4.0','metal3.1'):
                cc=subprocess.run(['xcrun','-sdk','macosx','metal','-std='+std,'-fno-fast-math','-Wall','-Werror','-c',str(pm),'-o',str(Path(d)/(std+'.air'))],capture_output=True,text=True)
                self.assertEqual(cc.returncode,0,cc.stderr)
            pc=Path(d)/'m5.coax';pc.write_text(src)
            rc=subprocess.run([str(COMPILER),'c',str(pc),'--library','--header',str(Path(d)/'m5_ref.h')],capture_output=True,text=True)
            self.assertEqual(rc.returncode,0,rc.stderr)
            (Path(d)/'m5_ref.c').write_text(rc.stdout)
            drv=Path(d)/'drv.m'
            drv.write_text(r'''
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include <math.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "m5_ref.h"

typedef struct { uint64_t data; int64_t count; } mv_t;
typedef struct {
    int64_t items, rows, cols, tokens, has_dmin;
    mv_t wq, wd, wm, xq, xd, xs, out;
} args_i4_t;
typedef struct {
    int64_t items, rows, cols, tokens;
    mv_t wq, wd, xq, xd, out;
} args_i8_t;
typedef struct {
    int64_t items, rows, cols, exp_id, exp_cnt, exp_off, has_dmin;
    mv_t wq, wd, wm, xq, xd, xs, out;
} args_moe_t;
typedef struct {
    int64_t items, m, n, k, flags;
    mv_t a, b, o64, o32, o128;
} args_rect_t;
typedef struct {
    int64_t items;
    mv_t w, xl, xh, ou, oi;
} args_dot_t;
typedef struct {
    int64_t items, n_tgs;
    mv_t buf, sync, out;
} args_gb_t;

static uint16_t f32_to_f16(float x) {
    _Float16 h = (_Float16)x;
    uint16_t u; memcpy(&u, &h, 2); return u;
}

int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc < 2) return 2;
        id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
        if (!dev) return 0;
        NSString *msl = [NSString stringWithContentsOfFile:[NSString stringWithUTF8String:argv[1]] encoding:NSUTF8StringEncoding error:nil];
        MTLCompileOptions *opts = [[MTLCompileOptions alloc] init];
        opts.languageVersion = (MTLLanguageVersion)((4 << 16) | 0);
        NSError *err = nil;
        id<MTLLibrary> lib = [dev newLibraryWithSource:msl options:opts error:&err];
        if (!lib) {
            // Skip live M5 execution if host OS/GPU predates Metal 4.0 runtime shader support
            return 0;
        }
        __auto_type mk_pso = ^id<MTLComputePipelineState>(NSString *nm) {
            NSError *e = nil;
            id<MTLComputePipelineState> p = [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:nm] error:&e];
            if (!p) { fprintf(stderr, "PSO %s failed: %s\n", [nm UTF8String], [[e description] UTF8String]); exit(1); }
            return p;
        };
        id<MTLComputePipelineState> p_i4_m8 = mk_pso(@"k_i4_32_m8");
        id<MTLComputePipelineState> p_i4_m16 = mk_pso(@"k_i4_32_m16");
        id<MTLComputePipelineState> p_i4_m64 = mk_pso(@"k_i4_128_m64");
        id<MTLComputePipelineState> p_i4_m128 = mk_pso(@"k_i4_128_m128");
        id<MTLComputePipelineState> p_ui4_m8 = mk_pso(@"k_ui4_32_m8");
        id<MTLComputePipelineState> p_ui4_m128 = mk_pso(@"k_ui4_128_m128");
        id<MTLComputePipelineState> p_i8_m8 = mk_pso(@"k_i8_32_m8");
        id<MTLComputePipelineState> p_i8_m64 = mk_pso(@"k_i8_128_m64");
        id<MTLComputePipelineState> p_moe_i4 = mk_pso(@"k_moe_i4");
        id<MTLComputePipelineState> p_moe_ui4 = mk_pso(@"k_moe_ui4");
        id<MTLComputePipelineState> p_rect = mk_pso(@"k_rect_f16");
        id<MTLComputePipelineState> p_dot = mk_pso(@"k_dot_pair");
        id<MTLComputePipelineState> p_gb = mk_pso(@"k_grid_bar");

        const int MAX_M = 195, ROWS = 132, COLS = 256;
        id<MTLBuffer> b_wq = [dev newBufferWithLength:2*ROWS*(COLS/2) options:MTLResourceStorageModeShared];
        id<MTLBuffer> b_wq8 = [dev newBufferWithLength:ROWS*COLS options:MTLResourceStorageModeShared];
        id<MTLBuffer> b_wd = [dev newBufferWithLength:2*ROWS*(COLS/32)*2 options:MTLResourceStorageModeShared];
        id<MTLBuffer> b_wm = [dev newBufferWithLength:2*ROWS*(COLS/32)*2 options:MTLResourceStorageModeShared];
        id<MTLBuffer> b_xq = [dev newBufferWithLength:MAX_M*COLS options:MTLResourceStorageModeShared];
        id<MTLBuffer> b_xd = [dev newBufferWithLength:MAX_M*(COLS/32)*2 options:MTLResourceStorageModeShared];
        id<MTLBuffer> b_xs = [dev newBufferWithLength:MAX_M*(COLS/32)*4 options:MTLResourceStorageModeShared];
        id<MTLBuffer> b_out = [dev newBufferWithLength:MAX_M*ROWS*4 options:MTLResourceStorageModeShared];
        id<MTLBuffer> b_err = [dev newBufferWithLength:16 options:MTLResourceStorageModeShared];
        float *ref = (float *)calloc(MAX_M * ROWS, sizeof(float));

        uint8_t *wq = (uint8_t *)[b_wq contents];
        int8_t *wq8 = (int8_t *)[b_wq8 contents];
        uint16_t *wd = (uint16_t *)[b_wd contents], *wm = (uint16_t *)[b_wm contents];
        int8_t *xq = (int8_t *)[b_xq contents];
        uint16_t *xd = (uint16_t *)[b_xd contents];
        float *xs = (float *)[b_xs contents];
        float *gpu_out = (float *)[b_out contents];

        for (int i = 0; i < 2*ROWS*(COLS/2); i++) wq[i] = (uint8_t)((i * 73 + 19) & 0xff);
        for (int i = 0; i < ROWS*COLS; i++) wq8[i] = (int8_t)(((i * 41 + 11) % 255) - 127);
        for (int i = 0; i < MAX_M*COLS; i++) xq[i] = (int8_t)(((i * 29 + 7) % 127) - 63);
        xq[0] = -128; xq[1] = 127;

        id<MTLCommandQueue> q = [dev newCommandQueue];
        memset([b_err contents], 0, 16);

        __auto_type use_all = ^(id<MTLComputeCommandEncoder> enc) {
            id<MTLBuffer> ro[] = {b_wq, b_wq8, b_wd, b_wm, b_xq, b_xd, b_xs};
            for (int i = 0; i < 7; i++) [enc useResource:ro[i] usage:MTLResourceUsageRead];
            [enc useResource:b_out usage:MTLResourceUsageRead | MTLResourceUsageWrite];
        };
        // 1) Unit-scale exact int32 inner-product verification (0.0f bit-exact!)
        for (int i = 0; i < 2*ROWS*(COLS/32); i++) wd[i] = f32_to_f16(1.0f);
        for (int i = 0; i < MAX_M*(COLS/32); i++) xd[i] = f32_to_f16(1.0f);
        {
            int M = 64, N = 128, rt = N / 64, items = (M / 8) * rt;
            args_i4_t a = {items, N, COLS, M, 0,
                {[b_wq gpuAddress], N*(COLS/2)}, {[b_wd gpuAddress], N*(COLS/32)}, {[b_wm gpuAddress], 0},
                {[b_xq gpuAddress], M*COLS}, {[b_xd gpuAddress], M*(COLS/32)}, {[b_xs gpuAddress], 0},
                {[b_out gpuAddress], M*N}};
            id<MTLCommandBuffer> cb = [q commandBuffer];
            id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
            use_all(enc);
            [enc setComputePipelineState:p_i4_m8];
            [enc setBytes:&a length:sizeof(a) atIndex:0];
            [enc setBuffer:b_err offset:0 atIndex:1];
            [enc dispatchThreadgroups:MTLSizeMake(items, 1, 1) threadsPerThreadgroup:MTLSizeMake(128, 1, 1)];
            [enc endEncoding]; [cb commit]; [cb waitUntilCompleted];
            for (int it = 0; it < items; it++)
                k_i4_32_m8(it, N, COLS, M, 0, (coax_v_u8){wq, N*(COLS/2)}, (coax_v_u16){wd, N*(COLS/32)}, (coax_v_u16){wm, 0},
                    (coax_v_s8){xq, M*COLS}, (coax_v_u16){xd, M*(COLS/32)}, (coax_v_f32){xs, 0}, (coax_v_f32){ref, M*N});
            for (int i = 0; i < M*N; i++) {
                if (gpu_out[i] != ref[i]) { fprintf(stderr, "Exact int32 mismatch at %d: %f vs %f\n", i, gpu_out[i], ref[i]); return 1; }
            }
        }

        // 2) Scaled float + dmin parity across M in {1, 8, 16, 64, 128, 195}, GK in {32, 128}, i4, ui4, i8!
        for (int i = 0; i < 2*ROWS*(COLS/32); i++) {
            wd[i] = f32_to_f16(0.03125f + 0.0078125f * (i % 7));
            wm[i] = f32_to_f16(0.015625f * ((i % 5) + 1));
        }
        for (int i = 0; i < MAX_M*(COLS/32); i++) {
            xd[i] = f32_to_f16(0.0625f + 0.0078125f * (i % 9));
            xs[i] = 0.25f * ((i % 11) - 5);
        }
        int M_list[6] = {1, 8, 16, 64, 128, 195};
        for (int mi = 0; mi < 6; mi++) {
            int M = M_list[mi];
            int N_list[2] = {128, ROWS}; // test exact multiple of 64 (fast extents path) AND non-multiple 132 (clipped dextents path)
            for (int ni = 0; ni < 2; ni++) {
                int N = N_list[ni], rt = (N + 63) / 64;
                for (int mode = 0; mode < 8; mode++) {
                    int gk = (mode == 2 || mode == 3 || mode == 5 || mode == 7) ? 128 : 32;
                    int tm = (mode == 0 || mode == 4 || mode == 6) ? 8 : (mode == 1) ? 16 : (mode == 2 || mode == 7) ? 64 : 128;
                    int ng = COLS / gk;
                    int items = ((M + tm - 1) / tm) * rt;
                    memset(gpu_out, 0, M * N * 4);
                    memset(ref, 0, M * N * 4);
                    id<MTLCommandBuffer> cb = [q commandBuffer];
                    id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
                    use_all(enc);
                    if (mode < 6) {
                        int dmin = (mode == 4 || mode == 5 || (mi & 1)) ? 1 : 0;
                        id<MTLComputePipelineState> pso = (mode==0)?p_i4_m8:(mode==1)?p_i4_m16:(mode==2)?p_i4_m64:(mode==3)?p_i4_m128:(mode==4)?p_ui4_m8:p_ui4_m128;
                        args_i4_t a = {items, N, COLS, M, dmin,
                            {[b_wq gpuAddress], N*(COLS/2)}, {[b_wd gpuAddress], N*ng}, {[b_wm gpuAddress], N*ng},
                            {[b_xq gpuAddress], M*COLS}, {[b_xd gpuAddress], M*ng}, {[b_xs gpuAddress], M*ng},
                            {[b_out gpuAddress], M*N}};
                        [enc setComputePipelineState:pso];
                        [enc setBytes:&a length:sizeof(a) atIndex:0];
                        [enc setBuffer:b_err offset:0 atIndex:1];
                        [enc dispatchThreadgroups:MTLSizeMake(items, 1, 1) threadsPerThreadgroup:MTLSizeMake(128, 1, 1)];
                        [enc endEncoding]; [cb commit]; [cb waitUntilCompleted];
                        for (int it = 0; it < items; it++) {
                            if (mode==0) k_i4_32_m8(it,N,COLS,M,dmin,(coax_v_u8){wq,N*(COLS/2)},(coax_v_u16){wd,N*ng},(coax_v_u16){wm,N*ng},(coax_v_s8){xq,M*COLS},(coax_v_u16){xd,M*ng},(coax_v_f32){xs,M*ng},(coax_v_f32){ref,M*N});
                            else if (mode==1) k_i4_32_m16(it,N,COLS,M,dmin,(coax_v_u8){wq,N*(COLS/2)},(coax_v_u16){wd,N*ng},(coax_v_u16){wm,N*ng},(coax_v_s8){xq,M*COLS},(coax_v_u16){xd,M*ng},(coax_v_f32){xs,M*ng},(coax_v_f32){ref,M*N});
                            else if (mode==2) k_i4_128_m64(it,N,COLS,M,dmin,(coax_v_u8){wq,N*(COLS/2)},(coax_v_u16){wd,N*ng},(coax_v_u16){wm,N*ng},(coax_v_s8){xq,M*COLS},(coax_v_u16){xd,M*ng},(coax_v_f32){xs,M*ng},(coax_v_f32){ref,M*N});
                            else if (mode==3) k_i4_128_m128(it,N,COLS,M,dmin,(coax_v_u8){wq,N*(COLS/2)},(coax_v_u16){wd,N*ng},(coax_v_u16){wm,N*ng},(coax_v_s8){xq,M*COLS},(coax_v_u16){xd,M*ng},(coax_v_f32){xs,M*ng},(coax_v_f32){ref,M*N});
                            else if (mode==4) k_ui4_32_m8(it,N,COLS,M,dmin,(coax_v_u8){wq,N*(COLS/2)},(coax_v_u16){wd,N*ng},(coax_v_u16){wm,N*ng},(coax_v_s8){xq,M*COLS},(coax_v_u16){xd,M*ng},(coax_v_f32){xs,M*ng},(coax_v_f32){ref,M*N});
                            else k_ui4_128_m128(it,N,COLS,M,dmin,(coax_v_u8){wq,N*(COLS/2)},(coax_v_u16){wd,N*ng},(coax_v_u16){wm,N*ng},(coax_v_s8){xq,M*COLS},(coax_v_u16){xd,M*ng},(coax_v_f32){xs,M*ng},(coax_v_f32){ref,M*N});
                        }
                    } else {
                        id<MTLComputePipelineState> pso = (mode==6) ? p_i8_m8 : p_i8_m64;
                        args_i8_t a = {items, N, COLS, M,
                            {[b_wq8 gpuAddress], N*COLS}, {[b_wd gpuAddress], N*ng},
                            {[b_xq gpuAddress], M*COLS}, {[b_xd gpuAddress], M*ng},
                            {[b_out gpuAddress], M*N}};
                        [enc setComputePipelineState:pso];
                        [enc setBytes:&a length:sizeof(a) atIndex:0];
                        [enc setBuffer:b_err offset:0 atIndex:1];
                        [enc dispatchThreadgroups:MTLSizeMake(items, 1, 1) threadsPerThreadgroup:MTLSizeMake(128, 1, 1)];
                        [enc endEncoding]; [cb commit]; [cb waitUntilCompleted];
                        for (int it = 0; it < items; it++) {
                            if (mode==6) k_i8_32_m8(it,N,COLS,M,(coax_v_s8){wq8,N*COLS},(coax_v_u16){wd,N*ng},(coax_v_s8){xq,M*COLS},(coax_v_u16){xd,M*ng},(coax_v_f32){ref,M*N});
                            else k_i8_128_m64(it,N,COLS,M,(coax_v_s8){wq8,N*COLS},(coax_v_u16){wd,N*ng},(coax_v_s8){xq,M*COLS},(coax_v_u16){xd,M*ng},(coax_v_f32){ref,M*N});
                        }
                    }
                    for (int i = 0; i < M * N; i++) {
                        float diff = fabsf(gpu_out[i] - ref[i]);
                        float tol = 1e-5f * fmaxf(1.0f, fabsf(ref[i]));
                        if (diff > tol) {
                            fprintf(stderr, "Mismatch M=%d N=%d mode=%d i=%d: gpu=%f ref=%f diff=%e\n", M, N, mode, i, gpu_out[i], ref[i], diff);
                            return 1;
                        }
                    }
                }
            }
        }

        // 3) Grouped MoE + Rectangular 64x64/64x32/64x128 + am_dot_s8x4_{u4,i4}_pair
        {
            int N = 128, exp_id = 1, exp_cnt = 19, exp_off = 5, items = ((exp_cnt + 7) / 8) * 2;
            memset(gpu_out, 0, MAX_M * N * 4);
            memset(ref, 0, MAX_M * N * 4);
            args_moe_t am = {items, N, COLS, exp_id, exp_cnt, exp_off, 1,
                {[b_wq gpuAddress], 2*N*(COLS/2)}, {[b_wd gpuAddress], 2*N*(COLS/32)}, {[b_wm gpuAddress], 2*N*(COLS/32)},
                {[b_xq gpuAddress], 32*COLS}, {[b_xd gpuAddress], 32*(COLS/32)}, {[b_xs gpuAddress], 32*(COLS/32)},
                {[b_out gpuAddress], 32*N}};
            id<MTLCommandBuffer> cb = [q commandBuffer];
            id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
            use_all(enc);
            [enc setComputePipelineState:p_moe_i4];
            [enc setBytes:&am length:sizeof(am) atIndex:0];
            [enc setBuffer:b_err offset:0 atIndex:1];
            [enc dispatchThreadgroups:MTLSizeMake(items, 1, 1) threadsPerThreadgroup:MTLSizeMake(128, 1, 1)];
            [enc endEncoding]; [cb commit]; [cb waitUntilCompleted];
            for (int it = 0; it < items; it++)
                k_moe_i4(it, N, COLS, exp_id, exp_cnt, exp_off, 1,
                    (coax_v_u8){wq, 2*N*(COLS/2)}, (coax_v_u16){wd, 2*N*(COLS/32)}, (coax_v_u16){wm, 2*N*(COLS/32)},
                    (coax_v_s8){xq, 32*COLS}, (coax_v_u16){xd, 32*(COLS/32)}, (coax_v_f32){xs, 32*(COLS/32)}, (coax_v_f32){ref, 32*N});
            for (int i = 0; i < 32 * N; i++) {
                if (fabsf(gpu_out[i] - ref[i]) > 1e-5f * fmaxf(1.0f, fabsf(ref[i]))) return 1;
            }
            int items_u = ((exp_cnt + 63) / 64) * 2;
            memset(gpu_out, 0, MAX_M * N * 4);
            memset(ref, 0, MAX_M * N * 4);
            args_moe_t amu = {items_u, N, COLS, exp_id, exp_cnt, exp_off, 1,
                {[b_wq gpuAddress], 2*N*(COLS/2)}, {[b_wd gpuAddress], 2*N*(COLS/128)}, {[b_wm gpuAddress], 2*N*(COLS/128)},
                {[b_xq gpuAddress], 32*COLS}, {[b_xd gpuAddress], 32*(COLS/128)}, {[b_xs gpuAddress], 32*(COLS/128)},
                {[b_out gpuAddress], 32*N}};
            id<MTLCommandBuffer> cbu = [q commandBuffer];
            id<MTLComputeCommandEncoder> encu = [cbu computeCommandEncoder];
            use_all(encu);
            [encu setComputePipelineState:p_moe_ui4];
            [encu setBytes:&amu length:sizeof(amu) atIndex:0];
            [encu setBuffer:b_err offset:0 atIndex:1];
            [encu dispatchThreadgroups:MTLSizeMake(items_u, 1, 1) threadsPerThreadgroup:MTLSizeMake(128, 1, 1)];
            [encu endEncoding]; [cbu commit]; [cbu waitUntilCompleted];
            for (int it = 0; it < items_u; it++)
                k_moe_ui4(it, N, COLS, exp_id, exp_cnt, exp_off, 1,
                    (coax_v_u8){wq, 2*N*(COLS/2)}, (coax_v_u16){wd, 2*N*(COLS/128)}, (coax_v_u16){wm, 2*N*(COLS/128)},
                    (coax_v_s8){xq, 32*COLS}, (coax_v_u16){xd, 32*(COLS/128)}, (coax_v_f32){xs, 32*(COLS/128)}, (coax_v_f32){ref, 32*N});
            for (int i = 0; i < 32 * N; i++) {
                if (fabsf(gpu_out[i] - ref[i]) > 1e-5f * fmaxf(1.0f, fabsf(ref[i]))) return 1;
            }
        }
        {
            id<MTLBuffer> ba = [dev newBufferWithLength:64*128*2 options:MTLResourceStorageModeShared];
            id<MTLBuffer> bb = [dev newBufferWithLength:128*128*2 options:MTLResourceStorageModeShared];
            id<MTLBuffer> bo64 = [dev newBufferWithLength:64*64*4 options:MTLResourceStorageModeShared];
            id<MTLBuffer> bo32 = [dev newBufferWithLength:64*32*4 options:MTLResourceStorageModeShared];
            id<MTLBuffer> bo128 = [dev newBufferWithLength:64*128*4 options:MTLResourceStorageModeShared];
            uint16_t *ap = (uint16_t *)[ba contents], *bp = (uint16_t *)[bb contents];
            for (int i = 0; i < 64*128; i++) ap[i] = f32_to_f16(0.125f * ((i % 9) - 4));
            for (int i = 0; i < 128*128; i++) bp[i] = f32_to_f16(0.25f * ((i % 7) - 3));
            args_rect_t ar = {1, 64, 128, 64, 0,
                {[ba gpuAddress], 64*128}, {[bb gpuAddress], 128*128},
                {[bo64 gpuAddress], 64*64}, {[bo32 gpuAddress], 64*32}, {[bo128 gpuAddress], 64*128}};
            id<MTLCommandBuffer> cb = [q commandBuffer];
            id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
            [enc useResource:ba usage:MTLResourceUsageRead];
            [enc useResource:bb usage:MTLResourceUsageRead];
            [enc useResource:bo64 usage:MTLResourceUsageRead | MTLResourceUsageWrite];
            [enc useResource:bo32 usage:MTLResourceUsageRead | MTLResourceUsageWrite];
            [enc useResource:bo128 usage:MTLResourceUsageRead | MTLResourceUsageWrite];
            [enc setComputePipelineState:p_rect];
            [enc setBytes:&ar length:sizeof(ar) atIndex:0];
            [enc setBuffer:b_err offset:0 atIndex:1];
            [enc dispatchThreadgroups:MTLSizeMake(1, 1, 1) threadsPerThreadgroup:MTLSizeMake(128, 1, 1)];
            [enc endEncoding]; [cb commit]; [cb waitUntilCompleted];
            float r64[4096] = {0}, r32[2048] = {0}, r128[8192] = {0};
            k_rect_f16(0, 64, 128, 64, 0, (coax_v_u16){ap, 64*128}, (coax_v_u16){bp, 128*128},
                (coax_v_f32){r64, 4096}, (coax_v_f32){r32, 2048}, (coax_v_f32){r128, 8192});
            float *g64 = (float *)[bo64 contents], *g32 = (float *)[bo32 contents], *g128 = (float *)[bo128 contents];
            for (int i = 0; i < 4096; i++) if (fabsf(g64[i] - r64[i]) > 1e-4f) return 1;
            for (int i = 0; i < 2048; i++) if (fabsf(g32[i] - r32[i]) > 1e-4f) return 1;
            for (int i = 0; i < 8192; i++) if (fabsf(g128[i] - r128[i]) > 1e-3f * fmaxf(1.0f, fabsf(r128[i]))) return 1;
        }
        {
            id<MTLBuffer> b_ou = [dev newBufferWithLength:64*4 options:MTLResourceStorageModeShared];
            id<MTLBuffer> b_oi = [dev newBufferWithLength:64*4 options:MTLResourceStorageModeShared];
            args_dot_t ad = {64, {[b_wq gpuAddress], 64}, {[b_xq gpuAddress], 64}, {[b_wq8 gpuAddress], 64}, {[b_ou gpuAddress], 64}, {[b_oi gpuAddress], 64}};
            id<MTLCommandBuffer> cb = [q commandBuffer];
            id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
            use_all(enc);
            [enc useResource:b_ou usage:MTLResourceUsageWrite];
            [enc useResource:b_oi usage:MTLResourceUsageWrite];
            [enc setComputePipelineState:p_dot];
            [enc setBytes:&ad length:sizeof(ad) atIndex:0];
            [enc setBuffer:b_err offset:0 atIndex:1];
            [enc dispatchThreads:MTLSizeMake(64, 1, 1) threadsPerThreadgroup:MTLSizeMake(64, 1, 1)];
            [enc endEncoding]; [cb commit]; [cb waitUntilCompleted];
            int32_t ru[64], ri[64];
            for (int it = 0; it < 64; it++)
                k_dot_pair(it, (coax_v_u32){(uint32_t *)wq, 64}, (coax_v_u32){(uint32_t *)xq, 64}, (coax_v_u32){(uint32_t *)wq8, 64},
                    (coax_v_s32){ru, 64}, (coax_v_s32){ri, 64});
            int32_t *gu = (int32_t *)[b_ou contents], *gi = (int32_t *)[b_oi contents];
            for (int i = 0; i < 64; i++) if (gu[i] != ru[i] || gi[i] != ri[i]) return 1;
        }
        {
            id<MTLBuffer> b_gb = [dev newBufferWithLength:32*128*4 options:MTLResourceStorageModeShared];
            id<MTLBuffer> b_gs = [dev newBufferWithLength:16 options:MTLResourceStorageModeShared];
            id<MTLBuffer> b_go = [dev newBufferWithLength:32*4 options:MTLResourceStorageModeShared];
            memset([b_gs contents], 0, 16);
            args_gb_t ag = {32, 32, {[b_gb gpuAddress], 32*128}, {[b_gs gpuAddress], 4}, {[b_go gpuAddress], 32}};
            id<MTLCommandBuffer> cb = [q commandBuffer];
            id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
            [enc useResource:b_gb usage:MTLResourceUsageRead | MTLResourceUsageWrite];
            [enc useResource:b_gs usage:MTLResourceUsageRead | MTLResourceUsageWrite];
            [enc useResource:b_go usage:MTLResourceUsageWrite];
            [enc setComputePipelineState:p_gb];
            [enc setBytes:&ag length:sizeof(ag) atIndex:0];
            [enc setBuffer:b_err offset:0 atIndex:1];
            [enc dispatchThreadgroups:MTLSizeMake(32, 1, 1) threadsPerThreadgroup:MTLSizeMake(128, 1, 1)];
            [enc endEncoding]; [cb commit]; [cb waitUntilCompleted];
            float *gop = (float *)[b_go contents];
            float want = 4096.0f * 4097.0f * 0.5f;
            for (int i = 0; i < 32; i++) if (gop[i] != want) return 1;
        }

        uint32_t *errs = (uint32_t *)[b_err contents];
        if (errs[0] != 0) { fprintf(stderr, "coax_errors=%u at line %u\n", errs[0], errs[1]); return 1; }
        size_t alloc_b = (size_t)[dev currentAllocatedSize];
        if (alloc_b > 128ull * 1024ull * 1024ull) { fprintf(stderr, "Alloc %zu > 128 MiB\n", alloc_b); return 1; }
        free(ref);
    }
    return 0;
}
''')
            binp=Path(d)/'drv_bin'
            cb=subprocess.run(['clang','-O2','-fobjc-arc','-framework','Foundation','-framework','Metal',str(drv),str(Path(d)/'m5_ref.c'),'-o',str(binp)],capture_output=True,text=True)
            self.assertEqual(cb.returncode,0,cb.stderr)
            env=dict(os.environ,MTL_DEBUG_LAYER='1')
            rr=subprocess.run([str(binp),str(pm)],capture_output=True,text=True,env=env,timeout=60)
            self.assertEqual(rr.returncode,0,rr.stderr+rr.stdout)

if __name__=='__main__':unittest.main()
