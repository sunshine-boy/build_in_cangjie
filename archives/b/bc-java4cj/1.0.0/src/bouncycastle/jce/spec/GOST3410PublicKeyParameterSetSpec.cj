// GOST3410PublicKeyParameterSetSpec.cj — 自动翻译
// 源: org.bouncycastle.jce.spec.GOST3410PublicKeyParameterSetSpec
// 模块: bouncycastle::jce::spec

use std::math

class GOST3410PublicKeyParameterSetSpec {

    public func getP(): BigInt {
    return this.p
    }

    public func getQ(): BigInt {
    return this.q
    }

    public func getA(): BigInt {
    return this.a
    }

    public func equals(o: Any): Bool {
    if (o instanceof GOST3410PublicKeyParameterSetSpec)        {
            GOST3410PublicKeyParameterSetSpec other = (GOST3410PublicKeyParameterSetSpec)o;
            
            return this.a == other.a && this.p == other.p && this.q.equals(other.q) {
    }
    return false
    }

    public func hashCode(): Int64 {
    return a.hash() ^ p.hash() ^ q.hash()
    }

}