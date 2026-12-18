#!/usr/bin/env python3
# Firm reason: 2 (independent compiler, ABI, diagnostic and native/Wasm-effect oracles; no product implementation)
"""coax cuda: compute-subset admission, kernel entry layout, and (when NVRTC
is installed) that the generated CUDA C compiles. No GPU is needed."""
import ctypes as C
import os, subprocess, tempfile, unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
COMPILER=Path(os.environ.get('COAX_TEST_COMPILER',ROOT/'bin/coax'))

KERNEL='''
twice :: (x:f32)->f32 {return x+x;}
scale :: (item:int,factor:f32,x:[]f32,out:[]f32) #export_c #effects(all) {
    acc:[4]f32;
    for i:0..<4 {acc[i]=twice(x[item])*factor;}
    out[item]=acc[3];
}
bits :: (item:int,w:[]u64,out:[]u32) #export_c #effects(all) {
    out[item]=cast,trunc(u32)(w[item]>>16)|add_wrap(cast(u32)1,cast(u32)2);
    for value:w {if value==0 {break;}}
}
// Reached only from a check: stays on the CPU.
label :: (x:f32)->string {if x>0 {return "positive";}return "other";}
#test "kernels run on the CPU too" {
    x:=[2]f32.[1,2];out:[2]f32;
    for i:0..<2 {scale(i,3,x[..],out[..]);}
    #assert out[0]==6 && out[1]==12;
    #assert label(out[0])=="positive";
}
'''

REFUSALS=[
    ('a string value','k :: (item:int,out:[]f32) #export_c #effects(all) {s:="x";out[item]=1;}'),
    ('a struct value','P :: struct {a:f32;}\nk :: (item:int,out:[]f32) #export_c #effects(all) {p:P;out[item]=p.a;}'),
    ('an enum value','E :: enum u8 {a;b;}\nk :: (item:int,out:[]f32) #export_c #effects(all) {e:=E.a;out[item]=1;}'),
    ('an array that is not a fixed array of at most 4096 scalars','k :: (item:int,out:[]f32) #export_c #effects(all) {a:[4097]f32;out[item]=a[0];}'),
    ('a view parameter of a kernel that is not a view of numbers','k :: (item:int,flags:[]bool,out:[]f32) #export_c #effects(all) {out[item]=1;}'),
    ('a view of something other than numbers','f :: (v:[]bool)->bool {return v[0];}\nk :: (item:int,out:[]f32) #export_c #effects(all) {a:[2]bool;if f(a[..]) {out[item]=1;}}'),
    ('a while loop','k :: (item:int,out:[]f32) #export_c #effects(all) {i:=0;while i<3 {i+=1;}out[item]=1;}'),
    ('defer','k :: (item:int,out:[]f32) #export_c #effects(all) {defer {out[item]=2;}out[item]=1;}'),
    ('#assert','k :: (item:int,out:[]f32) #export_c #effects(all) {#assert item>=0;out[item]=1;}'),
    ('print','#import "Basic";\nk :: (item:int,out:[]f32) #export_c #effects(all) {print("hi\\n");out[item]=1;}'),
    ('a #foreign call','host :: (x:f32)->f32 #foreign #effects(all);\nk :: (item:int,out:[]f32) #export_c #effects(all) {out[item]=host(1);}'),
    ('a recursive call','f :: (n:int)->int {if n<=0 {return 0;}return f(n-1);}\nk :: (item:int,out:[]f32) #export_c #effects(all) {out[item]=f32(f(item));}'),
    ('this storage intrinsic','k :: (item:int,out:[]u64) #export_c #effects(all) {out[item]=value_barrier(cast(u64)1);}'),
    ('a kernel that returns a value','k :: (item:int,out:[]f32)->int #export_c #effects(all) {out[item]=1;return 0;}'),
    ('a kernel whose first parameter is not its int work item','k :: (item:u32,out:[]f32) #export_c #effects(all) {out[0]=1;}'),
    ('a returned value that is not a scalar','f :: ()->[2]f32 {a:[2]f32;return a;}\nk :: (item:int,out:[]f32) #export_c #effects(all) {out[item]=f()[0];}'),
    ('a call chain deeper than 64',''.join('g%d :: ()->int {return g%d();}\n'%(i,i+1) for i in range(70))+'g70 :: ()->int {return 1;}\nk :: (item:int,out:[]f32) #export_c #effects(all) {out[item]=f32(g0());}'),
]

MMA=str((ROOT/'lib/compute/mma.coax').resolve())
APPLE=str((ROOT/'lib/compute/apple.coax').resolve())
WARP='#load "'+MMA+'";\n'+'''
tile :: (item:int,a:[]u32,b:[]u32,c:[]f32,d:[]f32) #export_c #effects(all) {
    fa:[128]u32;fb:[64]u32;fc:[128]f32;
    for lane:0..<32 {
        for j:0..<4 {fa[lane*4+j]=a[item*128+lane*4+j];fc[lane*4+j]=c[item*128+lane*4+j];}
        fb[lane*2]=b[item*64+lane*2];fb[2*lane+1]=b[item*64+lane*2+1];
        own:=lane*2;own+=1;
    }
    cu_mma_bf16_16x8x16(fa[..],fb[..],fc[..]);
    for lane:0..<32 {for j:0..<4 {d[item*128+lane*4+j]=fc[lane*4+j];}}
}
'''
def warp(body,arrays='fa:[128]u32;fb:[64]u32;fc:[128]f32;'):
    return '#load "'+MMA+'";\nwarp_kernel :: (item:int,out:[]f32) #export_c #effects(all) {'+arrays+body+'}'
WARP_REFUSALS=[
    ('a lane loop that is not for lane: 0..<32 in a kernel','f :: () {for lane:0..<32 {}}\nk :: (item:int,out:[]f32) #export_c #effects(all) {f();out[item]=1;}'),
    ('a per-lane index that is not lane*k+c into a [32*k] array',warp('for lane:0..<32 {fc[lane*4+4]=1;}')),
    ('a per-lane index that is not lane*k+c into a [32*k] array',warp('for lane:0..<32 {fc[lane*2]=1;}')),
    ('a per-lane index that is not lane*k+c into a [32*k] array',warp('for lane:0..<32 {fc[lane+lane]=1;}')),
    ('a per-lane array outside lane loops and device primitives',warp('for lane:0..<32 {fc[lane*4]=1;}out[item]=fc[0];')),
    ('a lane loop assigning a value the warp shares',warp('total:f32=0;for lane:0..<32 {fc[lane*4]=1;total=fc[lane*4];}out[item]=total;')),
    ('break or continue directly in a lane loop',warp('for lane:0..<32 {fc[lane*4]=1;if lane==3 {break;}}')),
    ('a device primitive with the wrong arguments',warp('for lane:0..<32 {fc[lane*4]=1;}cu_mma_bf16_16x8x16(fa[..],fa[0..<64],fc[..]);')),
    ('a device primitive with the wrong arguments',warp('for lane:0..<32 {fd[lane*3]=1;}cu_mma_bf16_16x8x16(fa[..],fb[..],fd[..]);','fa:[128]u32;fb:[64]u32;fd:[96]f32;')),
    ('a device primitive inside a lane loop',warp('for lane:0..<32 {fc[lane*4]=1;cu_mma_bf16_16x8x16(fa[..],fb[..],fc[..]);}')),
]

# Group kernels: thread loops, threadgroup and per-thread arrays, barriers.
GROUP='''
tile :: (item:int,n:int,x:[]f32,out:[]f32) #export_c #effects(all) {
    shared:[256]f32;own:[256]f32;
    for thread:0..<128 {
        for i:0..<2 {shared[thread+128*i]=x[item*256+thread+128*i];}
        own[thread*2]=1;own[thread*2+1]=2;
    }
    total:f32=0;
    for i:0..<256 {total+=shared[i];}
    for thread:0..<128 {
        out[item*128+thread]=shared[255-thread]+own[thread*2+1]+total;
    }
}
'''
def group(body,arrays='t:[256]f32;'):
    return 'group_kernel :: (item:int,out:[]f32) #export_c #effects(all) {'+arrays+body+'}'
GROUP_REFUSALS=[
    ('a thread loop that is not for thread: 0..<T in a kernel, with T a multiple of 32 from 32 to 1024',group('for thread:0..<48 {out[item]=1;}','')),
    ('a thread loop that is not for thread: 0..<T in a kernel, with T a multiple of 32 from 32 to 1024',group('for thread:0..<2048 {out[item]=1;}','')),
    ('a thread loop that is not for thread: 0..<T in a kernel, with T a multiple of 32 from 32 to 1024','f :: (out:[]f32) {for thread:0..<64 {out[thread]=1;}}\nk :: (item:int,out:[]f32) #export_c #effects(all) {f(out);}'),
    ('a thread loop inside a lane loop or another thread loop',group('for lane:0..<32 {for thread:0..<64 {out[thread]=1;}}','')),
    ('a group kernel whose thread loops and group primitives disagree on its size, or that has lane loops or the MMA primitive',group('for thread:0..<64 {out[thread]=1;}for thread:0..<128 {out[thread]=2;}','')),
    ('threadgroup arrays of more than 32768 bytes in one kernel',group('for thread:0..<128 {a[thread]=1;b[thread]=1;c[thread]=1;}for thread:0..<128 {out[thread]=a[4095-thread]+b[4095-thread]+c[4095-thread];}','a:[4096]f32;b:[4096]f32;c:[4096]f32;')),
    ('a threadgroup array declared inside a loop or branch, or used other than by indexing',group('for s:0..<2 {u:[256]f32;for thread:0..<128 {u[thread]=1;}for thread:0..<128 {out[thread]=u[255-thread];}}','')),
    ('a threadgroup array declared inside a loop or branch, or used other than by indexing','f :: (v:[256]f32)->f32 {return v[0];}\n'+group('for thread:0..<128 {t[thread]=1;}for thread:0..<128 {out[thread]=t[255-thread];}out[item]=f(t);')),
    ('a thread loop that writes a threadgroup array and touches elements another thread owns',group('for thread:0..<128 {t[thread]=1;out[thread]=t[(thread+1)%128];}')),
    ('a thread loop that writes a threadgroup array and touches elements another thread owns',group('for thread:0..<128 {t[thread*2+2]=1;}for thread:0..<128 {out[thread]=t[255-thread];}')),
    ('a thread loop that writes a threadgroup array and touches elements another thread owns',group('for thread:0..<128 {for i:0..<2 {t[thread+64*i]=1;}}for thread:0..<128 {out[thread]=t[255-thread];}')),
    ('a threadgroup array written outside thread loops',group('t[0]=1;for thread:0..<128 {out[thread]=t[255-thread];}')),
    ('a thread loop assigning a value the group shares',group('x:f32=0;for thread:0..<128 {x=1;}','')),
    ('break, continue or return directly in a thread loop',group('for thread:0..<128 {if thread==3 {break;}out[thread]=1;}','')),
    ('break, continue or return directly in a thread loop',group('for thread:0..<128 {if thread==3 {return;}out[thread]=1;}','')),
    ('a view written in a group kernel\'s shared code',group('for thread:0..<128 {out[thread]=1;}out[item]=2;','')),
    ('a view written in a group kernel\'s shared code','g :: (out:[]f32) {out[0]=1;}\n'+group('for thread:0..<128 {out[thread]=1;}g(out);','')),
]
def nvrtc():
    candidates=[os.environ.get('PSIONIC_NVRTC',''),os.path.join(os.environ.get('CUDA_HOME',''),'lib/libnvrtc.so.13'),
                os.path.expanduser('~/cuda-13.2/lib/libnvrtc.so.13'),'libnvrtc.so.13']
    for c in candidates:
        if not c:continue
        try:return C.CDLL(c)
        except OSError:pass
    return None

class Cuda(unittest.TestCase):
    def run_cuda(self,source,*flags):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'k.coax';p.write_text(source)
            return subprocess.run([str(COMPILER),'cuda',str(p),*flags],capture_output=True,text=True)
    def test_refusals_name_what_is_outside_the_subset(self):
        for reason,source in REFUSALS:
            with self.subTest(reason=reason):
                r=self.run_cuda(source)
                self.assertNotEqual(r.returncode,0)
                self.assertIn('error[E0700]',r.stderr)
                self.assertIn(reason+' is outside the CUDA compute subset',r.stderr)
                self.assertEqual(r.stdout,'')
    def test_warp_kernel_refusals(self):
        for reason,source in WARP_REFUSALS:
            with self.subTest(reason=reason,source=source):
                r=self.run_cuda(source)
                self.assertNotEqual(r.returncode,0)
                self.assertIn(reason+' is outside the CUDA compute subset',r.stderr)
    def test_group_kernel_refusals(self):
        for reason,source in GROUP_REFUSALS:
            with self.subTest(reason=reason,source=source):
                r=self.run_cuda(source)
                self.assertNotEqual(r.returncode,0)
                self.assertIn(reason+' is outside the CUDA compute subset',r.stderr)
    def test_group_kernels_use_shared_memory_and_barriers(self):
        r=self.run_cuda(GROUP,'--release');self.assertEqual(r.returncode,0,r.stderr)
        out=r.stdout
        self.assertIn('__shared__ coax_a256_f32 coax_tg_l_shared;',out);self.assertIn('coax_a256_f32 &l_shared = coax_tg_l_shared;',out)
        self.assertIn('float l_own[2] = {};',out);self.assertIn(') - l_thread * 2] =',out)
        self.assertNotIn('coax_tg_l_own',out)
        self.assertIn('const int64_t l_thread = (int64_t)threadIdx.x;',out)
        self.assertGreaterEqual(out.count('__syncthreads();'),5)  # zeroing, then both sides of each thread loop
        self.assertIn('if (blockDim.x != 128u) __trap();\n  int64_t coax_item = (int64_t)blockIdx.x;',out)
    def test_apple_matrix_primitives_are_refused(self):
        cases=[
            '#load "'+APPLE+'";\nk :: (item:int,w:[]u32,x:[]f32,out:[]f32) #export_c #effects(all) {am_matmul_bf16(128,16,64,64,32,16,0,0,w,x,out);}',
            '#load "'+APPLE+'";\nk :: (item:int,w:[]u32,x:[]u16,out:[]f32) #export_c #effects(all) {tg:[2048]u16=---;am_matmul_q4s4_bf16(128,8,32,64,256,8,0,0,w,x,out,tg[..]);}',
            '#load "'+APPLE+'";\nk :: (item:int,w:[]u32,x:[]u16,out:[]f32) #export_c #effects(all) {tg:[2048]u16=---;am_matmul_q6s4_bf16(128,8,32,64,256,8,0,0,w,x,out,tg[..]);}',
            '#load "'+APPLE+'";\nk :: (item:int,wq:[]u8,wd:[]u16,wm:[]u16,xq:[]s8,xd:[]u16,xs:[]f32,out:[]f32) #export_c #effects(all) {am_matmul_i8_i4_gk32(128,8,64,64,128,8,0,0,wq,wd,wm,xq,xd,xs,0,out);}',
            '#load "'+APPLE+'";\nk :: (item:int,wq:[]u8,wd:[]u16,wm:[]u16,xq:[]s8,xd:[]u16,xs:[]f32,out:[]f32) #export_c #effects(all) {am_matmul_i8_ui4_gk128(128,64,64,64,128,64,0,0,wq,wd,wm,xq,xd,xs,1,out);}',
            '#load "'+APPLE+'";\nk :: (item:int,wq:[]s8,wd:[]u16,xq:[]s8,xd:[]u16,out:[]f32) #export_c #effects(all) {am_matmul_i8_i8_gk128(128,64,64,64,128,64,0,0,wq,wd,xq,xd,out);}',
            '#load "'+APPLE+'";\nk :: (item:int,wq:[]u8,wd:[]u16,wm:[]u16,xq:[]s8,xd:[]u16,xs:[]f32,out:[]f32) #export_c #effects(all) {am_moe_matmul_i8_i4(128,8,64,32,64,128,0,8,0,0,0,wq,wd,wm,xq,xd,xs,0,out);}',
            '#load "'+APPLE+'";\nk :: (item:int,a:[]u16,b:[]u16,out:[]f32) #export_c #effects(all) {am_matmul_f16_tile(128,64,64,64,64,64,0,64,0,64,0,64,0,a,b,out);}',
            '#load "'+APPLE+'";\nk :: (item:int,sync:[]u32) #export_c #effects(all) {am_grid_barrier(128,sync,0,4);}',
            '#load "'+APPLE+'";\nk :: (item:int,a:[]u32,b:[]u32,out:[]s32) #export_c #effects(all) {out[item]=am_dot_s8x4_u4_pair(a[item],b[item],b[item],0);}',
            '#load "'+APPLE+'";\nk :: (item:int,a:[]u32,b:[]u32,out:[]s32) #export_c #effects(all) {out[item]=am_dot_s8x4_i4_pair(a[item],b[item],b[item],0);}',
            '#load "'+APPLE+'";\nk :: (item:int,a:[]u32,b:[]u32,out:[]s32) #export_c #effects(all) {out[item]=am_dot_s8x4(a[item],b[item],0);}',
            '#load "'+APPLE+'";\nk :: (item:int,out:[]f32) #export_c #effects(all) {for lane:0..<32 {out[lane]=am_simd_xor_f32(1.0f32,1);}}',
            '#load "'+APPLE+'";\nk :: (item:int,out:[]s32) #export_c #effects(all) {for lane:0..<32 {out[lane]=am_simd_xor_s32(3,1);}}',
            '#load "'+APPLE+'";\nk :: (item:int,src:[]u32,out:[]u32) #export_c #effects(all) {q:[4]u32;am_load_u32x4(src,item,q[..]);out[item]=q[0];}',
        ]
        for src in cases:
            r=self.run_cuda(src)
            self.assertNotEqual(r.returncode,0,src)
            self.assertIn('an Apple matrix primitive in a CUDA kernel is outside the CUDA compute subset',r.stderr)
    def test_warp_kernels_keep_per_lane_values_and_emit_one_mma(self):
        r=self.run_cuda(WARP,'--release');self.assertEqual(r.returncode,0,r.stderr)
        out=r.stdout
        self.assertIn('uint32_t l_fa[4] = {};',out);self.assertIn('uint32_t l_fb[2] = {};',out);self.assertIn('float l_fc[4] = {};',out)
        self.assertIn('const int64_t l_lane = (int64_t)(threadIdx.x & 31u);',out)
        self.assertIn('l_fa[(',out);self.assertIn(') - l_lane * 4] =',out);self.assertIn(') - l_lane * 2] =',out)
        for fn in ('coax_k_tile(','coax_k_tile_n32('):
            at=out.index('static __device__ void '+fn)
            body=out[at:out.index('\n}\n',at)]
            self.assertEqual(body.count('mma.sync.aligned.m16n8k16.row.col.f32.bf16.bf16.f32'),1)
        self.assertIn('if (coax_items <= 1073741824',out)
        self.assertIn('int64_t coax_item = ((int64_t)blockIdx.x * (int64_t)blockDim.x + (int64_t)threadIdx.x) >> 5;',out)
        self.assertNotIn('coax_p_cu_mma',out)  # the primitive's body is its CPU meaning only
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'w.coax';p.write_text(WARP)
            self.assertEqual(subprocess.run([str(COMPILER),'c',str(p),'--library'],capture_output=True,text=True).returncode,0)
    def test_a_loop_named_lane_with_other_bounds_is_ordinary(self):
        r=self.run_cuda('k :: (item:int,n:int,out:[]f32) #export_c #effects(all) {sum:f32=0;for lane:0..<n {sum+=1;}for lane:0..<16 {sum+=2;}out[item]=sum;}')
        self.assertEqual(r.returncode,0,r.stderr)
        self.assertNotIn('threadIdx.x & 31u',r.stdout)
        self.assertIn('if (coax_item >= coax_items) return;',r.stdout)
    def test_a_module_needs_a_kernel(self):
        r=self.run_cuda('f :: (x:f32)->f32 {return x;}')
        self.assertNotEqual(r.returncode,0);self.assertIn('error[E0701]',r.stderr)
    def test_the_same_source_is_still_a_c_library(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'k.coax';p.write_text(KERNEL)
            self.assertEqual(subprocess.run([str(COMPILER),'test',str(p)],capture_output=True,text=True).returncode,0)
            self.assertEqual(subprocess.run([str(COMPILER),'c',str(p),'--library'],capture_output=True,text=True).returncode,0)
    def test_kernels_get_an_item_count_and_a_work_item(self):
        for flags in ([],['--release']):
            r=self.run_cuda(KERNEL,*flags)
            self.assertEqual(r.returncode,0,r.stderr)
            out=r.stdout
            self.assertIn('extern "C" __global__ void scale(int64_t coax_items, float l_factor, coax_v_f32 l_x, coax_v_f32 l_out)',out)
            self.assertIn('int64_t coax_item = (int64_t)blockIdx.x * (int64_t)blockDim.x + (int64_t)threadIdx.x;',out)
            self.assertIn('if (coax_item >= coax_items) return;',out)
            self.assertIn('coax_k_scale(coax_item, l_factor, l_x, l_out);',out)
            self.assertIn('static __device__ float coax_p_twice(float l_x)',out)
            self.assertIn('#pragma unroll',out)
            self.assertIn('__trap()',out)
            self.assertNotIn('coax_p_label',out)  # reached only from a check
            self.assertNotIn('printf',out)
            self.assertNotIn('#include',out)  # NVRTC has no libc headers
            self.assertIn(('coax_wadd_s64' if flags else 'coax_add_s64')+'(',out)
    def test_generated_cuda_compiles_with_nvrtc(self):
        lib=nvrtc()
        if lib is None:self.skipTest('NVRTC is not installed')
        for source,flags in ((KERNEL,[]),(KERNEL,['--release']),(WARP,['--release']),(GROUP,[]),(GROUP,['--release'])):
            r=self.run_cuda(source,*flags);self.assertEqual(r.returncode,0,r.stderr)
            prog=C.c_void_p()
            self.assertEqual(lib.nvrtcCreateProgram(C.byref(prog),r.stdout.encode(),b'k.cu',0,None,None),0)
            opts=(C.c_char_p*3)(b'--gpu-architecture=compute_89',b'--fmad=false',b'--std=c++17')
            rc=lib.nvrtcCompileProgram(prog,3,opts)
            size=C.c_size_t();lib.nvrtcGetProgramLogSize(prog,C.byref(size));log=C.create_string_buffer(size.value)
            lib.nvrtcGetProgramLog(prog,log)
            self.assertEqual(rc,0,log.value.decode())
            self.assertNotIn(b'error',log.value)
            lib.nvrtcDestroyProgram(C.byref(prog))
    def test_cuda_narrow_32bit_body_and_1b_bound(self):
        src='''nk :: (item:int,n:int,big:int,x:[]f32,out:[]f32) #export_c #effects(all) {
    i:=item*4;s:=0;
    for j:0..<4 {s+=1;if i+j<n {out[i+j]=x[i+j]*2;}}
    k:=big*big;w:=0;
    for j:0..<n {w=w*2+1;}
    d:=n-8;q:=item%d;
    out[item]+=cast(f32) (s+w+q)+cast(f32) k;
}
'''
        r=self.run_cuda(src,'--release');self.assertEqual(r.returncode,0,r.stderr)
        out=r.stdout
        at=out.index('static __device__ void coax_k_nk_n32(int64_t l_item, int64_t l_n, int64_t l_big, coax_v_f32 l_x, coax_v_f32 l_out) {')
        n32=out[at:out.index('\n}\n',at)]
        self.assertIn('uint32_t l_i = ',n32)
        self.assertIn('int32_t l_s = ',n32)
        self.assertIn('int32_t l_q = coax_mod32(',n32)
        self.assertIn('int64_t l_k = ',n32)
        self.assertIn('int64_t l_w = ',n32)
        self.assertIn('coax_elem32_v_f32(l_out, ',n32)
        entry=out[out.index('extern "C" __global__ void nk('):]
        self.assertIn('if (coax_items <= 1073741824 && l_n >= 0 && l_n <= 1073741824',entry)
        self.assertIn('l_out.count <= 2147483647) coax_k_nk_n32(coax_item',entry)
        self.assertIn('else coax_k_nk(coax_item',entry)
    def test_release_versioned_for_hoists_slice_and_vec4_bounds(self):
        src='#load "'+MMA+'";\n'+'''
dot_vec :: (item:int,cols4:int,w:[]u32,x:[]f32,out:[]f32) #export_c #effects(all) {
    acc:s32=0;
    buf:[4]u32;
    for k:0..<cols4 {
        cu_ldg_u32x4(w,item*cols4+k,buf[..]);
        acc=cu_dp4a(buf[0],0x01010101,acc);
        out[item]+=x[k]*f32(acc);
    }
}
'''
        r_dbg=self.run_cuda(src);self.assertEqual(r_dbg.returncode,0,r_dbg.stderr)
        self.assertNotIn('typedef struct { int64_t lo, hi; } coax_iv;',r_dbg.stdout)
        r_rel=self.run_cuda(src,'--release');self.assertEqual(r_rel.returncode,0,r_rel.stderr)
        out=r_rel.stdout
        self.assertIn('typedef struct { int64_t lo, hi; } coax_iv;',out)
        self.assertIn('.hi < ((l_w).count >> 2);',out)
        at=out.index('if (coax_ok')
        fast=out[at:out.index('\n    else\n',at)]
        self.assertIn('coax_cu_ldg_u32x4(coax_ro_l_w, ',fast)
        self.assertIn('(coax_ro_l_x[',fast)
        self.assertNotIn('coax_index',fast)
        self.assertNotIn('coax_elem',fast)
    def test_compute_intrinsics_lower_to_inline_ptx_and_ldg(self):
        src='#load "'+MMA+'";\n'+'''
intr_k :: (item:int,src:[]u32,out:[]f32) #export_c #effects(all) {
    for lane:0..<32 {
        q:[4]u32;lo:[1]f32;hi:[1]f32;
        cu_ldg_u32x4(src,item*32+lane,q[..]);
        acc:=cu_dp4a(q[0],q[1],0);
        acc=cu_shfl_xor_s32(acc,1);
        cu_f16_pair_to_f32(q[2],lo[..],hi[..]);
        v:=cu_f16_to_f32(q[3])+lo[0]+hi[0]+f32(acc);
        v=cu_shfl_xor_f32(v,2);
        out[item*32+lane]=v;
    }
}
#test "intr_k matches CPU semantics" {
    src:[128]u32;out:[32]f32;
    for i:0..<128 {src[i]=0;}
    for lane:0..<32 {
        src[lane*4+0]=0x0201fffe; // -2, -1, 1, 2
        src[lane*4+1]=0x01010101; // sum = 0
        src[lane*4+2]=0x40003c00; // lo=1.0, hi=2.0
        src[lane*4+3]=0x3800;     // 0.5
    }
    intr_k(0,src[..],out[..]);
    #assert out[0]==3.5f32;
}
'''
        r=self.run_cuda(src,'--release');self.assertEqual(r.returncode,0,r.stderr)
        out=r.stdout
        self.assertIn('dp4a.s32.s32',out)
        self.assertIn('__shfl_xor_sync(0xffffffffu,',out)
        self.assertIn('cvt.f32.f16',out)
        self.assertIn('__ldg(reinterpret_cast<const uint4 *>(src) + idx4)',out)
        self.assertNotIn('coax_p_cu_',out)
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'i.coax';p.write_text(src)
            self.assertEqual(subprocess.run([str(COMPILER),'test',str(p)],capture_output=True,text=True).returncode,0)
    def test_multi_warp_group_admission_and_divergence_refusal(self):
        mw='#load "'+MMA+'";\n'+'''
mw_k :: (item:int,a:[]u32,b:[]u32,out:[]f32) #export_c #effects(all) {
    fa:[512]u32;fb:[256]u32;fc:[512]f32;
    for thread:0..<128 {
        for j:0..<4 {fa[thread*4+j]=a[thread*4+j];fc[thread*4+j]=0;}
        for j:0..<2 {fb[thread*2+j]=b[thread*2+j];}
    }
    cu_mma_bf16_16x8x16(fa[..],fb[..],fc[..]);
    for thread:0..<128 {
        v:=fc[thread*4];
        if thread/32==1 {
            v+=cu_shfl_xor_f32(1.0f32,1);
        }
        if (thread>>5)<2 {
            v+=f32(cu_shfl_xor_s32(2,2));
        }
        out[item*128+thread]=v;
    }
}
#test "multi-warp mma runs on CPU" {
    a:[512]u32;b:[256]u32;out:[128]f32;
    for i:0..<512 {a[i]=0x3f803f80;}
    for i:0..<256 {b[i]=0x3f803f80;}
    mw_k(0,a[..],b[..],out[..]);
    #assert out[0]==18.0f32 && out[32]==19.0f32 && out[64]==16.0f32;
}
'''
        r=self.run_cuda(mw,'--release');self.assertEqual(r.returncode,0,r.stderr)
        self.assertIn('mma.sync.aligned.m16n8k16.row.col.f32.bf16.bf16.f32',r.stdout)
        self.assertIn('coax_cu_shfl_xor_f32(',r.stdout)
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'mw.coax';p.write_text(mw)
            self.assertEqual(subprocess.run([str(COMPILER),'test',str(p)],capture_output=True,text=True).returncode,0)
        mw_in_thread='#load "'+MMA+'";\n'+'''
mw_it :: (item:int,a:[]u32,b:[]u32,out:[]f32) #export_c #effects(all) {
    fa:[512]u32;fb:[256]u32;fc:[512]f32;
    for thread:0..<128 {
        for j:0..<4 {fa[thread*4+j]=a[thread*4+j];fc[thread*4+j]=0;}
        for j:0..<2 {fb[thread*2+j]=b[thread*2+j];}
        cu_mma_bf16_16x8x16(fa[..],fb[..],fc[..]);
        if thread/32==1 {
            la:[4]u32;lb:[2]u32;lc:[4]f32;
            cu_mma_bf16_16x8x16(la[..],lb[..],lc[..]);
            out[item*128+thread]=fc[thread*4]+lc[0];
        } else {
            out[item*128+thread]=fc[thread*4];
        }
    }
}
'''
        rit=self.run_cuda(mw_in_thread,'--release');self.assertEqual(rit.returncode,0,rit.stderr)
        self.assertIn('mma.sync.aligned.m16n8k16.row.col.f32.bf16.bf16.f32',rit.stdout)
        bad_cases=[
            '#load "'+MMA+'";\nk :: (item:int,out:[]f32) #export_c #effects(all) {out[item]=cu_shfl_xor_f32(1.0f32,1);}',
            '#load "'+MMA+'";\nk :: (item:int,out:[]f32) #export_c #effects(all) {for thread:0..<128 {if thread<16 {out[thread]=cu_shfl_xor_f32(1.0f32,1);}}}',
            '#load "'+MMA+'";\nk :: (item:int,out:[]f32) #export_c #effects(all) {fa:[512]u32;fb:[256]u32;fc:[512]f32;for thread:0..<128 {if thread%2==0 {cu_mma_bf16_16x8x16(fa[..],fb[..],fc[..]);}out[thread]=fc[thread*4];}}',
            '#load "'+MMA+'";\nh :: (x:s32)->s32 {return cu_shfl_xor_s32(x,1);}\nk :: (item:int,out:[]f32) #export_c #effects(all) {for thread:0..<64 {if thread==0 {out[0]=f32(h(1));}}}',
        ]
        for bad in bad_cases:
            rb=self.run_cuda(bad)
            self.assertNotEqual(rb.returncode,0)
            self.assertIn('error[E0700]',rb.stderr)
            self.assertIn('a warp primitive outside a warp or 32-multiple thread loop, or inside a divergent branch is outside the CUDA compute subset',rb.stderr)
    def test_readonly_restrict_and_adjacent_barrier_elision(self):
        elide='''
k :: (item:int,x:[]f32,out:[]f32) #export_c #effects(all) {
    sh:[128]f32=---;
    for thread:0..<128 {sh[thread]=x[item*128+thread];}
    for thread:0..<128 {out[item*128+thread]=sh[127-thread];}
}
'''
        r=self.run_cuda(elide,'--release');self.assertEqual(r.returncode,0,r.stderr)
        out=r.stdout
        at=out.index('static __device__ void coax_k_k_n32(int64_t l_item, coax_v_f32 l_x, coax_v_f32 l_out, coax_a128_f32 &coax_tg_l_sh) {')
        body=out[at:out.index('\n}\n',at)]
        self.assertIn('const float * __restrict__ coax_ro_l_x = l_x.data;',body)
        self.assertNotIn('coax_ro_l_out',body)
        self.assertEqual(body.count('__syncthreads();'),3)
        war='''
k :: (item:int,x:[]f32,out:[]f32) #export_c #effects(all) {
    sh:[128]f32=---;
    for thread:0..<128 {sh[thread]=x[item*128+thread];}
    s:=sh[0];
    for thread:0..<128 {sh[thread]=x[thread]+s;}
    for thread:0..<128 {out[item*128+thread]=sh[127-thread];}
}
'''
        rw=self.run_cuda(war,'--release');self.assertEqual(rw.returncode,0,rw.stderr)
        atw=rw.stdout.index('static __device__ void coax_k_k_n32(int64_t l_item, coax_v_f32 l_x, coax_v_f32 l_out, coax_a128_f32 &coax_tg_l_sh) {')
        bodyw=rw.stdout[atw:rw.stdout.index('\n}\n',atw)]
        self.assertEqual(bodyw.count('__syncthreads();'),5)
    def test_l2_cache_hint_loads_cs_and_last(self):
        src='#load "'+MMA+'";\n'+'''
l2_k :: (item:int,cols4:int,w_stream:[]u32,w_res:[]u32,out:[]u32) #export_c #effects(all) {
    acc:u32=0;
    q_cs:[4]u32;q_last:[4]u32;
    for k:0..<cols4 {
        cu_ldg_cs_u32x4(w_stream,item*cols4+k,q_cs[..]);
        cu_ldg_last_u32x4(w_res,item*cols4+k,q_last[..]);
        acc=add_wrap(acc,add_wrap(q_cs[0],q_last[3]));
    }
    out[item]=acc;
}
#test "l2_k matches CPU semantics" {
    ws:[8]u32;wr:[8]u32;out:[1]u32;
    for i:0..<8 {ws[i]=cast(u32)(10+i);wr[i]=cast(u32)(100+i);}
    l2_k(0,2,ws[..],wr[..],out[..]);
    #assert out[0]==(10+103)+(14+107);
}
'''
        r=self.run_cuda(src,'--release');self.assertEqual(r.returncode,0,r.stderr)
        out=r.stdout
        self.assertIn('uint4 v = __ldcs(reinterpret_cast<const uint4 *>(src) + idx4);',out)
        self.assertIn('createpolicy.fractional.L2::evict_last.b64 pol, 1.0;',out)
        self.assertIn('ld.global.nc.L2::cache_hint.v4.u32',out)
        self.assertNotIn('coax_p_cu_ldg_',out)
        at=out.rindex('static __device__ void coax_k_l2_k_n32(')
        n32=out[at:out.index('\n}\n',at)]
        self.assertIn('const uint32_t * __restrict__ coax_ro_l_w_stream = l_w_stream.data;',n32)
        self.assertIn('const uint32_t * __restrict__ coax_ro_l_w_res = l_w_res.data;',n32)
        self.assertNotIn('coax_ro_l_out',n32)
        fast_at=n32.index('if (coax_ok')
        fast=n32[fast_at:n32.index('\n    else\n',fast_at)]
        slow=n32[n32.index('\n    else\n',fast_at):]
        self.assertIn('coax_cu_ldg_cs_u32x4(coax_ro_l_w_stream, ',fast)
        self.assertIn('coax_cu_ldg_last_u32x4(coax_ro_l_w_res, ',fast)
        self.assertNotIn('coax_index',fast)
        self.assertIn('coax_index32(',slow)
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'l2.coax';p.write_text(src)
            self.assertEqual(subprocess.run([str(COMPILER),'test',str(p)],capture_output=True,text=True).returncode,0)
        for fn in ('cu_ldg_cs_u32x4','cu_ldg_last_u32x4'):
            bad='#load "'+MMA+'";\nk :: (item:int,src:[]u32,out:[]u32) #export_c #effects(all) {q:[3]u32;'+fn+'(src,item,q[..]);out[item]=q[0];}'
            rb=self.run_cuda(bad)
            self.assertNotEqual(rb.returncode,0)
            self.assertIn('a device primitive with the wrong arguments is outside the CUDA compute subset',rb.stderr)
    def test_warp_match_ballot_shfl_sync_ffs_and_popc_uniformity(self):
        src='#load "'+MMA+'";\n'+'''
warp_moe_k :: (item:int,ids:[]s32,weights:[]f32,ranks:[]s32,out:[]f32) #export_c #effects(all) {
    for thread:0..<256 {
        lane:=thread%32;
        tok:=item*8+thread/32;
        pid:s32=-1;
        w:f32=0;
        if lane<8 {
            pid=ids[tok*8+lane];
            w=weights[tok*8+lane];
        }
        same:=cu_match_any_sync(cast,trunc(u32)pid);
        ranks[tok*32+lane]=cu_popc(same&((cast(u32)1<<cast(u32)lane)-1));
        local_mask:=cu_ballot_sync(pid!=-1);
        active_cnt:=cast(int)cu_popc(local_mask);
        mask:=local_mask;
        acc:f32=0;
        for step:0..<active_cnt {
            k:=cast(int)cu_ffs(mask)-1;
            row:=cu_shfl_sync_s32(pid,k);
            wk:=cu_shfl_sync_f32(w,k);
            if row>=0 {
                acc+=wk*f32(row+1);
            }
            mask=mask&sub_wrap(mask,1);
        }
        if lane==0 {
            out[tok]=acc;
        }
    }
}
#test "warp_moe_k matches single-lane CPU fallback" {
    ids:[256]s32;weights:[256]f32;ranks:[256]s32;out:[8]f32;
    for i:0..<256 {ids[i]=-1;weights[i]=0;ranks[i]=-1;}
    ids[0]=3;weights[0]=0.5f32;
    warp_moe_k(0,ids[..],weights[..],ranks[..],out[..]);
    #assert ranks[0]==0 && out[0]==2.0f32 && out[1]==0.0f32;
}
'''
        r=self.run_cuda(src,'--release');self.assertEqual(r.returncode,0,r.stderr)
        out=r.stdout
        self.assertIn('__match_any_sync(0xffffffffu, v)',out)
        self.assertIn('__ballot_sync(0xffffffffu, pred ? 1 : 0)',out)
        self.assertIn('__shfl_sync(0xffffffffu, v, (int)(src_lane & 31), 32)',out)
        self.assertIn('__ffs((int)x)',out)
        self.assertIn('__popc(x)',out)
        self.assertNotIn('coax_p_cu_',out)
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'wm.coax';p.write_text(src)
            self.assertEqual(subprocess.run([str(COMPILER),'test',str(p)],capture_output=True,text=True).returncode,0)
        bad_cases=[
            # warp-sync primitives outside warp/group kernel
            '#load "'+MMA+'";\nk :: (item:int,out:[]u32) #export_c #effects(all) {out[item]=cu_match_any_sync(cast(u32)item);}',
            '#load "'+MMA+'";\nk :: (item:int,out:[]u32) #export_c #effects(all) {out[item]=cu_ballot_sync(item==0);}',
            '#load "'+MMA+'";\nk :: (item:int,out:[]f32) #export_c #effects(all) {out[item]=cu_shfl_sync_f32(1.0f32,0);}',
            # cu_match_any_sync inside divergent branch
            '#load "'+MMA+'";\nk :: (item:int,out:[]u32) #export_c #effects(all) {for thread:0..<64 {if thread<16 {out[thread]=cu_match_any_sync(1);}}}',
            # cu_match_any_sync result is non-uniform, so branching on it makes inner warp-sync divergent
            '#load "'+MMA+'";\nk :: (item:int,out:[]u32) #export_c #effects(all) {for thread:0..<64 {m:=cu_match_any_sync(cast(u32)thread);if m==1 {out[thread]=cu_ballot_sync(true);}}}',
            # cu_shfl_sync with non-uniform src_lane produces a non-uniform result
            '#load "'+MMA+'";\nk :: (item:int,out:[]u32) #export_c #effects(all) {for thread:0..<64 {s:=cu_shfl_sync_s32(1,thread%32);if s==0 {out[thread]=cu_ballot_sync(true);}}}',
        ]
        for bad in bad_cases:
            rb=self.run_cuda(bad)
            self.assertNotEqual(rb.returncode,0,bad)
            self.assertIn('error[E0700]',rb.stderr)
            self.assertIn('a warp primitive outside a warp or 32-multiple thread loop, or inside a divergent branch is outside the CUDA compute subset',rb.stderr)

if __name__=='__main__':unittest.main()
