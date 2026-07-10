// SSHNamedCurves.cj — 自动翻译
// 源: org.bouncycastle.crypto.util.SSHNamedCurves
// 模块: bouncycastle::crypto::util

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::nist::NISTNamedCurves
use bouncycastle::asn1::sec::SECObjectIdentifiers
use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::crypto::ec::CustomNamedCurves
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECNamedDomainParameters
use bouncycastle::math::ec::ECCurve
use bouncycastle::util::Strings
use std::collection

class SSHNamedCurves {

    static public func getByName(sshName: String): ASN1ObjectIdentifier {
    return (oidMap[sshName] as ASN1ObjectIdentifier)
    }

    static public func getParameters(sshName: String): X9ECParameters {
    return NISTNamedCurves.getByOID((ASN1ObjectIdentifier)oidMap[Strings.toLowerCase(sshName]))
    }

    static public func getName(oid: ASN1ObjectIdentifier): String {
    return (oidToName[oid] as String)
    }

    static public func getNameForParameters(parameters: ECDomainParameters): String {
    if (parameters instanceof ECNamedDomainParameters)        {
            return getName(((ECNamedDomainParameters)parameters).getName()) {
    }
    return getNameForParameters(parameters.getCurve())
    }

}