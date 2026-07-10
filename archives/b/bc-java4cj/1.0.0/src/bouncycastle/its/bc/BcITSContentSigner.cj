// BcITSContentSigner.cj — 自动翻译
// 源: org.bouncycastle.its.bc.BcITSContentSigner
// 模块: bouncycastle::its::bc

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::sec::SECObjectIdentifiers
use bouncycastle::asn1::teletrust::TeleTrusTObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::crypto::Digest
use bouncycastle::crypto::io::DigestOutputStream
use bouncycastle::crypto::params::ECNamedDomainParameters
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::crypto::signers::DSADigestSigner
use bouncycastle::crypto::signers::ECDSASigner
use bouncycastle::its::ITSCertificate
use bouncycastle::its::operator::ITSContentSigner
use bouncycastle::operator::OperatorCreationException
use bouncycastle::operator::bc::BcDefaultDigestProvider
use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use std::io

class BcITSContentSigner {

    public func getAssociatedCertificate(): ITSCertificate {
    return signerCert
    }

    public func getAssociatedCertificateDigest(): Array<Int8> {
    return Arrays.clone(parentDigest)
    }

    public func getDigestAlgorithm(): AlgorithmIdentifier {
    return digestAlgo
    }

    public func getOutputStream(): OutputStream {
    return DigestOutputStream(digest)
    }

    public func isForSelfSigning(): Bool {
    return parentData == null
    }

    public func getCurveID(): ASN1ObjectIdentifier {
    return curveID
    }

    public func getSignature(): Array<Int8> {
    let clientCertDigest: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(clientCertDigest, 0)
    final DSADigestSigner signer = new DSADigestSigner(new ECDSASigner(), digest)
    signer.init(true, privKey)
    signer.update(clientCertDigest, 0, clientCertDigest.size)
    signer.update(parentDigest, 0, parentDigest.size)
    return signer.generateSignature()
    }

}