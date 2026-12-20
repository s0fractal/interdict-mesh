"""Writes odd but mostly valid Rust files: constants with generated types and values, under #[cfg(test)] and not.

usage: programs.py SEED COUNT DIR"""
import random,pathlib,sys
r=random.Random(int(sys.argv[1])); N=int(sys.argv[2]); out=pathlib.Path(sys.argv[3]); out.mkdir(parents=True,exist_ok=True)
c=[0]
def nm(): c[0]+=1; return f"K{c[0]}"
def ch(*a): return r.choice(a)
def ex(d):
    if d<=0: return ch("1","N","u8::MAX","b'{'","'\"'","b'<'","\"}\".len()","r#\"a\"b{\"#.len()","'\\''","0x1f_u8","-1")
    e=lambda: ex(d-1)
    return ch(lambda:f"{e()} << {e()}",lambda:f"({e()} < {e()}) as usize",lambda:f"{e()} >> {e()}",lambda:f"({e()} > {e()}) as u8",lambda:f"{{ {e()} }}",
      lambda:f"if {e()} < {e()} {{ {e()} }} else {{ {e()} }}",lambda:f"f::<{ty(d-1)}>({e()}, {e()})",lambda:f"{{ const {nm()}: {ty(d-1)} = {e()}; {e()} }}",
      lambda:f"match {e()} {{ 1 => {e()}, _ => {e()} }}",lambda:f"[{e()}; {e()}]",lambda:f"({e()}, {e()})",lambda:f"S {{ a: {e()}, b: {e()} }}",lambda:f"|x: u8| -> u8 {{ {e()} }}",
      lambda:f"{{ #[cfg(test)] let a = {e()}; {e()} }}",lambda:f"{{ /* ; < \" */ {e()} }}",lambda:f"({e()} >= {e()}) as u8",lambda:f"({e()} <= {e()}) as u8",lambda:f"loop {{ break {e()} }}")()
def ty(d):
    if d<=0: return ch("u8","usize","Foo","&'static str","&'a u8","*const u8","bool","a::B","f64")
    t=lambda: ty(d-1)
    return ch(lambda:f"[{t()}; {ex(d-1)}]",lambda:f"&[{t()}]",lambda:f"Foo<{t()}>",lambda:f"Foo<{t()}, {{ {ex(d-1)} }}>",lambda:f"({t()}, {t()})",lambda:f"fn({t()}) -> {t()}",
      lambda:f"&'static dyn Iterator<Item = {t()}>",lambda:f"Option<Foo<{t()}>>",lambda:f"<{t()} as T>::Out",lambda:f"unsafe extern \"C\" fn({t()})",lambda:f"&'static (dyn Fn({t()}) -> {t()} + Sync)",lambda:f"dyn for<'a> Fn(&'a {t()})")()
def attr(): return ch("","","","#[cfg(test)]\n","#[cfg(kani)] ","#[allow(dead_code)]\n","#[cfg(test)]\n#[doc = \"a, } ; b\"]\n","/// doc ; } \"\n","#[cfg(not(test))]\n")
def dec(d): return f"{ch('','pub ','pub(crate) ')}{ch('const','static','static mut')} {nm()}:{ch(' ','')}{ty(d)}{ch(' = ','= ')}{ex(d)};\n"
def item(d):
    k=r.randrange(11); D=d-1
    if d<=0 or k<3: return attr()+dec(2)
    if k==3: return attr()+f"mod m{nm()} {{\n{''.join(item(D) for _ in range(3))}}}\n"
    if k==4: return attr()+f"pub struct S{nm()}<A, B> {{\n{''.join(attr()+f'f{i}: {ty(2)},'+chr(10) for i in range(4))}}}\n"
    if k==5: return attr()+f"pub struct T{nm()}({', '.join(attr().strip().split('//')[0]+' '+ty(2) for _ in range(3))});\n"
    if k==6: return attr()+f"enum E{nm()} {{ {''.join(attr()+ch(f'V{i}({ty(2)}), ',f'V{i} {{ a: {ty(1)} }}, ',f'V{i}, ') for i in range(4))}}}\n"
    if k==7: return attr()+f"impl<A, B> Foo<A, {{ {ex(1)} }}> for X {{\n{''.join(attr()+dec(2) for _ in range(2))}{attr()}fn g(a: {ty(2)}) -> {ty(1)} {{ {ex(2)} }}\n}}\n"
    if k==8: return attr()+f"fn h{nm()}(a: {ty(1)}, {ch('','#[cfg(test)] ')}b: {ty(2)}) -> {ty(1)} where A: B<C> {{ {attr()}let x: {ty(1)} = {ex(2)}; {attr()}{dec(1)} {ex(2)} }}\n"
    if k==9: return attr()+f"type A{nm()}<T> = {ty(2)};\n"
    return attr()+f"fn m{nm()}() {{ match x {{ {attr()}1 => {ex(1)}, {attr()}2 => {{ {ex(1)} }} {attr()}3 if a < b => {ex(2)}, _ => {ex(2)} }} }}\n"
for i in range(N): (out/f"z{i}.rs").write_text("".join(item(3) for _ in range(4)))
