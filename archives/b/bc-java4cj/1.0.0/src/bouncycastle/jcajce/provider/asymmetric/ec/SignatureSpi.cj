// SignatureSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.ec.SignatureSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::ec

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DSAExt
use bouncycastle::crypto::Digest
use bouncycastle::crypto::digests::NullDigest
use bouncycastle::crypto::digests::RIPEMD160Digest
use bouncycastle::crypto::digests::SHA1Digest
use bouncycastle::crypto::digests::SHA224Digest
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::digests::SHA384Digest
use bouncycastle::crypto::digests::SHA3Digest
use bouncycastle::crypto::digests::SHA512Digest
use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::crypto::signers::DSAEncoding
use bouncycastle::crypto::signers::ECDSASigner
use bouncycastle::crypto::signers::ECNRSigner
use bouncycastle::crypto::signers::HMacDSAKCalculator
use bouncycastle::crypto::signers::PlainDSAEncoding
use bouncycastle::crypto::signers::StandardDSAEncoding
use bouncycastle::crypto::util::DigestFactory
use bouncycastle::jcajce::provider::asymmetric::util::DSABase
use bouncycastle::jcajce::provider::asymmetric::util::DSAEncoder
use bouncycastle::jcajce::provider::asymmetric::util::ECUtil
use bouncycastle::jce::interfaces::ECPublicKey
use bouncycastle::jce::provider::BouncyCastleProvider
use std::io
use std::math
use std::security

interface SignatureSpi {

    public func engineInitVerify(publicKey: PublicKey) {
    let param: CipherParameters = ECUtils.generatePublicKeyParameter(publicKey)
    digest.reset()
    signer.init(false, param)
    }

    public func doEngineInitSign(privateKey: PrivateKey, random: SecureRandom) {
    var param: CipherParameters
    param = ECUtils.generatePrivateKeyParameter(privateKey)
    digest.reset()
    if (random != null)        {
            signer.init(true, new ParametersWithRandom(param, random)) {
    }
    else        {
            signer.init(true, param);
        }
    }

}