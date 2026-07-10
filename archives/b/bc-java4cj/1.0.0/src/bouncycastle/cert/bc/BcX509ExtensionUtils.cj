// BcX509ExtensionUtils.cj — 自动翻译
// 源: org.bouncycastle.cert.bc.BcX509ExtensionUtils
// 模块: bouncycastle::cert::bc

use bouncycastle::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::AuthorityKeyIdentifier
use bouncycastle::asn1::x509::SubjectKeyIdentifier
use bouncycastle::cert::X509ExtensionUtils
use bouncycastle::crypto::Digest
use bouncycastle::crypto::digests::SHA1Digest
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::util::SubjectPublicKeyInfoFactory
use bouncycastle::operator::DigestCalculator
use std::io

class BcX509ExtensionUtils {

    public func createAuthorityKeyIdentifier(publicKey: AsymmetricKeyParameter): AuthorityKeyIdentifier {
    return super.createAuthorityKeyIdentifier(SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(publicKey))
    }

    public func createSubjectKeyIdentifier(publicKey: AsymmetricKeyParameter): SubjectKeyIdentifier {
    return super.createSubjectKeyIdentifier(SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(publicKey))
    }

    public func getAlgorithmIdentifier(): AlgorithmIdentifier {
    return AlgorithmIdentifier(OIWObjectIdentifiers.idSHA1)
    }

    public func getOutputStream(): OutputStream {
    return bOut
    }

    public func getDigest(): Array<Int8> {
    let bytes: Array<Int8> = bOut.toByteArray()
    bOut.reset()
    let sha1: Digest = SHA1Digest()
    sha1.update(bytes, 0, bytes.size)
    let digest: Array<Int8> = Array<Int8>(sha1.getDigestSize())
    sha1.doFinal(digest, 0)
    return digest
    }

}