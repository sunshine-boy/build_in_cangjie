// DSAUtil.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.dsa.DSAUtil
// 模块: bouncycastle::jcajce::provider::asymmetric::dsa

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::DSAParameters
use bouncycastle::crypto::params::DSAPrivateKeyParameters
use bouncycastle::internal::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::util::Arrays
use bouncycastle::util::Fingerprint
use std::math
use std::security

interface for {

    static public func isDsaOid(algOid: ASN1ObjectIdentifier): Bool {
    var i = 0
    while (i != dsaOids.size) {
        if (algOid == dsaOids[i]) {
            return true
        }
        i++
    }
    return false
    }

    public func generatePublicKeyParameter(key: PublicKey): AsymmetricKeyParameter {
    if (key instanceof BCDSAPublicKey)        {
            return ((BCDSAPublicKey)key).engineGetKeyParameters() {
    }
    if (key instanceof DSAPublicKey)        {
            return new BCDSAPublicKey((DSAPublicKey)key).engineGetKeyParameters() {
    }
    try        {
            byte[]  bytes = key.getEncoded();

            BCDSAPublicKey bckey = new BCDSAPublicKey(SubjectPublicKeyInfo.getInstance(bytes));

            return bckey.engineGetKeyParameters();
        }
    catch (Exception e)        {
            throw new InvalidKeyException("can't identify DSA public key: " + key.type.getName());
        }
    }

    public func generatePrivateKeyParameter(key: PrivateKey): AsymmetricKeyParameter {
    if (key instanceof DSAPrivateKey)        {
            DSAPrivateKey    k = (DSAPrivateKey)key;

            return new DSAPrivateKeyParameters(k.getX(),
                new DSAParameters(k.getParams().getP(), k.getParams().getQ(), k.getParams().getG())) {
    }
    throw InvalidKeyException("can't identify DSA private key.")
    }

}