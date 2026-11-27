"""Synthetic integration tests. Never load or execute the user's native payload.
The only native code called by these tests is an explicitly authored 11-byte
XOR fixture, or an INT3 fixture used to check SEH error handling.
"""
import hashlib, json, struct, subprocess, sys, tempfile
from pathlib import Path
import pefile
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

EXE=Path(sys.argv[1]).resolve()
KEY=bytes.fromhex('0dbd6f43c9769d4e59f60b8432362e3e9eced74a4d0c01d7b60c68323583e44d')
IV=bytes(range(16));MASK=(1<<64)-1;PAGE=4096;SIZE=5*PAGE;BASE=0x140000000
SEED=0x16f11fe89b0d677c;MULT=0x6eed0e9da4d94a4f
XOR_FIXTURE=bytes.fromhex('8a01 413000 8a02 41304001 c3')

def pack(b,offset,fmt,*v):struct.pack_into('<'+fmt,b,offset,*v)
def mix(h,x):
    v=((h^x^0x432e)*MULT)&MASK
    return ((v^((v>>32)>>(v>>60)))*MULT)&MASK
def hash_page(b):
    h=SEED
    for (x,) in struct.iter_unpack('<Q',b):h=mix(h,x)
    return h
def header_hash(b):
    h=SEED
    for x in b[0x3c:4096]:h=mix(h,x)
    return h
def encode(b):return bytes((x+3*i+(b[i+1] if i+1<len(b) else 0))&255 for i,x in enumerate(b))
def encrypt(b,iv):
    e=Cipher(algorithms.AES(KEY),modes.CBC(iv)).encryptor()
    return e.update(bytes(b))+e.finalize()
def mt19937(seed):
    a=[seed&0xffffffff]
    for i in range(1,624):a.append((1812433253*(a[-1]^(a[-1]>>30))+i)&0xffffffff)
    while True:
        for i in range(624):
            y=(a[i]&0x80000000)|(a[(i+1)%624]&0x7fffffff)
            a[i]=a[(i+397)%624]^(y>>1)^(0x9908b0df if y&1 else 0)
        for y in a:
            y^=y>>11;y^=(y<<7)&0x9d2c5680;y^=(y<<15)&0xefc60000;y^=y>>18
            yield y&0xffffffff

def fixture(mode, fault=False, bad_hash=False, bad_layout=False, bad_offsets=False, bad_reloc=False):
    b=bytearray(SIZE);nt=0x80;opt=nt+24
    b[:2]=b'MZ';pack(b,0x3c,'I',nt);pack(b,nt,'I',0x4550)
    pack(b,nt+4,'HHIIIHH',0x8664,4,0,0,0,0xf0,0x2022)
    pack(b,opt,'H',0x20b);pack(b,opt+16,'I',0x1000)
    pack(b,opt+24,'Q',BASE if bad_layout else 0)
    pack(b,opt+32,'II',4096,512);pack(b,opt+56,'II',SIZE,0x400)
    pack(b,opt+68,'H',3);pack(b,opt+108,'I',16)
    dirs={2:(0x4000,32),5:(0x3000,24),6:(0x2300,28),9:(0x2100,40),12:(0x2000,8)}
    for i,(rva,n) in dirs.items():pack(b,opt+112+8*i,'II',rva,n)
    for i,(name,flags) in enumerate([(b'.text',0x60000020),(b'.data',0xc0000040),(b'.reloc',0x42000040),(b'.rsrc',0x40000040)]):
        off=nt+0x108+40*i; b[off:off+8]=name.ljust(8,b'\0')
        pack(b,off+8,'IIIIIIHHI',4096,(i+1)*4096,0,0,0,0,0,0,flags)
        for j in range(4096):b[(i+1)*4096+j]=(i*17+j*13)&255
    pack(b,0x2020,'Q',0x1100)
    pack(b,0x2100,'QQQQII',0x2180,0x21a0,0x2200,0x21c0,0,0)
    pack(b,0x21c0,'QQ',0x1100,0)
    pack(b,0x2300,'IIHHIIII',0,0,0,0,2,16,0x2400,0xdead)
    reloc=[0x20,0x100,0x108,0x110,0x118,0x1c0]
    pack(b,0x3000,'II',0x2000,24)
    for i,off in enumerate(reloc):pack(b,0x3008+2*i,'H',((3 if bad_reloc and i==0 else 10)<<12)|off)
    pack(b,0x3014,'HH',0,0)
    plain=bytes(b);hashes=b''.join(struct.pack('<Q',hash_page(b[i:i+PAGE])) for i in range(0,SIZE,PAGE))
    if bad_hash:hashes=hashes[:8]+bytes([hashes[8]^1])+hashes[9:]
    rng=mt19937(header_hash(b[:4096])&0xffffffff)
    paged=mode in (2,3)
    params=b''.join(struct.pack('<I',next(rng)) for _ in range(12)) if paged else bytes(next(rng)&255 for _ in range(309))
    b[0x1000]^=params[0 if paged else 0x50];b[0x1001]^=params[0x20 if paged else 0xcb]
    routine=b'\xcc\xc3' if fault else XOR_FIXTURE
    native=routine*50
    offsets=[i*len(routine) for i in range(50)]
    if bad_offsets:offsets[1]=offsets[0]
    body=b''.join(struct.pack('<I',o) for o in offsets)+native
    blob=struct.pack('<I',4+len(body))+encode(body)
    if paged:
        # Metadata visits pages 4 (resource), 3 (relocation), 2 (TLS/IAT/template).
        for p in (2,3,4):
            iv=bytearray(IV);pack(iv,0,'Q',struct.unpack_from('<Q',iv)[0]^p)
            b[p*PAGE:(p+1)*PAGE]=encrypt(b[p*PAGE:(p+1)*PAGE],iv)
    else:b[:PAGE]=encode(b[:PAGE])
    inner=bytes(b)+hashes+blob
    if mode==0:return inner,plain
    outer=bytearray(0x262);pack(outer,0x200,'QH',0x3c7a8a0ccb53e178,mode);outer[0x24a:0x25a]=IV
    if mode==1:
        pad=16-len(inner)%16;cipher=encrypt(inner+bytes([pad])*pad,IV)
        pack(outer,0x25a,'Q',len(cipher));return bytes(outer)+cipher,plain
    if mode==2:
        payload=bytearray(inner);payload[:PAGE]=encrypt(plain[:PAGE],IV)
        payload.extend(bytes((-len(payload))%PAGE));pack(outer,0x25a,'Q',len(payload))
        return bytes(outer)+payload,plain
    saved=(len(inner)+PAGE-1)//PAGE*PAGE
    payload=bytearray(inner);payload.extend(bytes(saved-len(payload)))
    payload.extend(encrypt(plain[:PAGE],IV));pack(outer,0x25a,'Q',saved)
    payload[:len(outer)]=outer
    return bytes(payload),plain

def run(*args,ok=True):
    p=subprocess.run([str(EXE),*map(str,args)],capture_output=True,text=True,timeout=30)
    if (p.returncode==0)!=ok:raise AssertionError(f'Unexpected exit {p.returncode}: {args}\n{p.stdout}\n{p.stderr}')
    return p

def verify_output(path,plain):
    out=path.read_bytes();pe=pefile.PE(data=out)
    assert pe.OPTIONAL_HEADER.ImageBase==BASE
    assert pe.OPTIONAL_HEADER.SizeOfImage==SIZE
    assert pe.OPTIONAL_HEADER.CheckSum==pe.generate_checksum()
    assert out[:2]==b'MZ' and out[2:0x3c]==bytes(0x3a)
    expected=bytearray(plain)
    for off in (0x2020,0x2100,0x2108,0x2110,0x2118,0x21c0):
        pack(expected,off,'Q',struct.unpack_from('<Q',expected,off)[0]+BASE)
    pack(expected,0x2318,'I',0x1800)
    for i,s in enumerate(pe.sections):
        assert s.SizeOfRawData==4096 and s.PointerToRawData==0x400+i*4096
        assert s.get_data()==expected[s.VirtualAddress:s.VirtualAddress+4096],s.Name
    return hashlib.sha256(out).hexdigest()

def main():
    passed=[]
    with tempfile.TemporaryDirectory(prefix='eac_cpp_tests_') as folder:
        root=Path(folder);hashes=[]
        for mode in (0,1,2,3):
            data,plain=fixture(mode);src=root/f'mode{mode}.bin';dst=root/f'mode{mode}.out';src.write_bytes(data)
            result=run('--inspect',src)
            assert 'Selected native pages: 1\n' in result.stdout
            assert not dst.exists();passed.append(f'mode {mode} inspection')
            refused=run(src,dst,ok=False);assert '--allow-native' in refused.stderr and not dst.exists()
            passed.append(f'mode {mode} native execution opt-in enforced')
            run('--allow-native',src,dst);hashes.append(verify_output(dst,plain))
            assert src.read_bytes()==data
            passed.append(f'mode {mode} native XOR fixture, PRNG parameters, page hash, relocations, debug pointer, checksum, exact section bytes')
        assert len(set(hashes))==1;passed.append('all four representations rebuild byte-identical output')
        existing=root/'existing.bin';existing.write_bytes(b'keep me')
        run('--allow-native',root/'mode1.bin',existing,ok=False)
        assert existing.read_bytes()==b'keep me';passed.append('existing output preserved')
        extraction=root/'extracted';run('--inspect','--extract-dir',extraction,root/'mode1.bin')
        assert (extraction/'native_code.bin').read_bytes()==XOR_FIXTURE*50
        run('--inspect','--extract-dir',extraction,root/'mode1.bin',ok=False)
        passed.append('data-only extraction and no-clobber directory')
        default=root/'unicode è fixture.bin';default.write_bytes(fixture(1)[0])
        run('--allow-native',default);verify_output(default.with_name(default.stem+'_dec.bin'),fixture(1)[1])
        passed.append('Unicode input and default output naming')
        for name,kwargs,text in [('bad-layout',{'bad_layout':True},'PE layout'),('bad-offsets',{'bad_offsets':True},'offsets'),('bad-hash',{'bad_hash':True},'hash mismatch'),('bad-reloc',{'bad_reloc':True},'relocation type'),('fault',{'fault':True},'raised')]:
            src=root/(name+'.bin');src.write_bytes(fixture(1,**kwargs)[0]);dst=root/(name+'.out')
            result=run('--allow-native',src,dst,ok=False)
            assert text in result.stderr and not dst.exists(),result.stderr
            passed.append(f'reject {name}')
        for i,raw in enumerate([b'',b'\x00'*100,fixture(1)[0][:-1]]):
            src=root/f'truncated{i}.bin';src.write_bytes(raw)
            run('--inspect',src,ok=False);passed.append(f'reject empty/truncated {i}')
        run('--help');run('--allow-native',ok=False);run('--unknown',root/'mode1.bin',ok=False)
        passed.append('CLI help and invalid arguments')
    print(json.dumps({'passed':len(passed),'checks':passed,'native_code_executed':'only authored XOR and INT3 synthetic fixtures; no user sample native code'},indent=2))

if __name__=='__main__':main()
