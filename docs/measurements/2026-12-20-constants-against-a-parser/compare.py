"""Every const and static with a value that tree-sitter sees in DIR and scripts/check-numeric-contracts.py passes over.

usage: compare.py CHECKER DIR     (pip install tree-sitter tree-sitter-rust)"""
import sys,importlib.util,pathlib,collections,re,time
from tree_sitter import Language,Parser
import tree_sitter_rust as R
spec=importlib.util.spec_from_file_location("c",sys.argv[1]); C=importlib.util.module_from_spec(spec); sys.modules["c"]=C; spec.loader.exec_module(C)
P=Parser(Language(R.language()))
files=[p for p in sorted(pathlib.Path(sys.argv[2]).rglob("*.rs")) if p.stat().st_size<150_000]
miss=collections.Counter(); ex=collections.defaultdict(list); n=tot=err=under=0; t0=time.time()
CFG=re.compile(r"#\[\s*cfg\s*\(([^)]*)\)\s*\]")
for f in files:
    b=f.read_bytes()
    try: s=b.decode()
    except UnicodeDecodeError: continue
    tree=P.parse(b)
    if tree.root_node.has_error: err+=1; continue
    n+=1
    code=C.strip_comments_and_strings(s); built=C.strip_cfg_test_items(code)
    for mode,src in (("all",code),("built",built)):
        got=C.Declared(); probs=[]
        a=(src,s,"f",got,probs)
        C._extract_consts(*a[:C._extract_consts.__code__.co_argcount])   # a version before this one takes four
        names={k[1] for k in got}; 
        if len(src)!=len(s): miss["length"]+=1; ex["length"].append(str(f)); break
        def walk(node,test):
            global tot,under
            skip=False
            for ch in node.children:
                if ch.type=="attribute_item":
                    a=b[ch.start_byte:ch.end_byte].decode(); m=CFG.fullmatch(a.strip())
                    if m and C._CFG_TOKEN_RE.search(m.group(1)): skip=True
                    continue
                if ch.type in ("line_comment","block_comment"): continue
                if ch.type==",": skip=False; continue
                if node.type=="match_arm" and skip: walk(ch,True); continue
                if ch.type in ("const_item","static_item") and ch.child_by_field_name("value") is not None:
                    nm=b[ch.child_by_field_name("name").start_byte:ch.child_by_field_name("name").end_byte].decode().removeprefix("r#")
                    ty=b[ch.child_by_field_name("type").start_byte:ch.child_by_field_name("type").end_byte].decode() if ch.child_by_field_name("type") else ""
                    if nm!="_" and not (mode=="built" and (test or skip)):
                        tot+=1
                        if nm not in names and not C._is_text(C.strip_comments_and_strings(ty)):
                            miss[mode]+=1; ex[mode].append((f.name,ch.start_point[0]+1,nm,ty[:80]))
                walk(ch,test or skip)
                if ch.type!="attribute_item": skip=False
        walk(tree.root_node,False)
print(f"{n} files ({err} not parsed), {tot} declarations compared, missed {dict(miss)}, {time.time()-t0:.0f} s")
for k,v in ex.items():
    for x in v[:14]: print(k,x)
sys.exit(bool(miss))
