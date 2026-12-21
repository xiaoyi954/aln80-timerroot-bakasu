import struct
class KO:
    def __init__(self,path):
        self.path=path
        self.buf=open(path,'rb').read()
        b=self.buf
        (self.e_shoff,)=struct.unpack_from('<Q',b,0x28)
        (self.e_shentsize,self.e_shnum,self.e_shstrndx)=struct.unpack_from('<HHH',b,0x3a)
        self.secs=[]
        for i in range(self.e_shnum):
            o=self.e_shoff+i*self.e_shentsize
            name,typ,flags,addr,off,size,link,info,align,entsize=struct.unpack_from('<IIQQQQIIQQ',b,o)
            self.secs.append(dict(i=i,name=name,typ=typ,flags=flags,addr=addr,off=off,size=size,link=link,info=info,entsize=entsize))
        shstr=self.secs[self.e_shstrndx]
        def sname(n):
            e=b.index(b'\0',shstr['off']+n)
            return b[shstr['off']+n:e].decode()
        for s in self.secs: s['sname']=sname(s['name'])
        # symtab
        self.syms=[]
        for s in self.secs:
            if s['typ']==2: # SYMTAB
                strt=self.secs[s['link']]
                n=s['size']//24
                for k in range(n):
                    o=s['off']+k*24
                    name,info,other,shndx,val,size=struct.unpack_from('<IBBHQQ',b,o)
                    e=b.index(b'\0',strt['off']+name)
                    nm=b[strt['off']+name:e].decode('latin1')
                    self.syms.append(dict(i=k,name=nm,info=info,shndx=shndx,val=val,size=size))
        self.byname={}
        for s in self.syms:
            if s['name'] and s['name'] not in self.byname: self.byname[s['name']]=s
        # relas: map target_section -> list
        self.relas={}
        for s in self.secs:
            if s['typ']==4: # RELA
                tgt=self.secs[s['info']]
                lst=[]
                n=s['size']//24
                for k in range(n):
                    o=s['off']+k*24
                    r_off,r_info,r_add=struct.unpack_from('<QQq',b,o)
                    lst.append((r_off,r_info>>32,r_info&0xffffffff,r_add))
                self.relas[tgt['i']]=lst
    def find_rela_to(self, symname):
        si=self.byname[symname]['i']
        out=[]
        for si_t,lst in self.relas.items():
            for r_off,rsym,rtype,radd in lst:
                if rsym==si: out.append((si_t,r_off,rtype,radd))
        return out
