// PKIXCertPathValidatorResult.cj — 自动翻译
// 源: java.security.cert.PKIXCertPathValidatorResult
// 模块: java::security::cert

use std::security

class represents {

    public func getTrustAnchor(): TrustAnchor {
    return trustAnchor
    }

    public func getPolicyTree(): PolicyNode {
    return policyTree
    }

    public func getPublicKey(): PublicKey {
    return subjectPublicKey
    }

    public func clone(): Any {
    try {
        return super.clone();
    }
    catch ( CloneNotSupportedException ex ) {
        throw new InternalError( ex.toString() );
    }
    }

    public func toString(): String {
    let s: StringBuilder = StringBuilder()
    s.append( "PKIXCertPathValidatorResult: [ \n" )
    s.append( "  Trust Anchor: ").append(getTrustAnchor()).append('\n' )
    s.append( "  Policy Tree: ").append(getPolicyTree()).append('\n' )
    s.append( "  Subject Public Key: ").append(getPublicKey()).append("\n]" )
    return s.toString()
    }

}