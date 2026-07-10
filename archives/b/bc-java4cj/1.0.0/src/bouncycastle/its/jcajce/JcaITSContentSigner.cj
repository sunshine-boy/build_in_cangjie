// JcaITSContentSigner.cj — 自动翻译
// 源: org.bouncycastle.its.jcajce.JcaITSContentSigner
// 模块: bouncycastle::its::jcajce

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::sec::SECObjectIdentifiers
use bouncycastle::asn1::teletrust::TeleTrusTObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::its::ITSCertificate
use bouncycastle::its::operator::ITSContentSigner
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::operator::DigestCalculator
use bouncycastle::operator::DigestCalculatorProvider
use bouncycastle::operator::OperatorCreationException
use bouncycastle::operator::jcajce::JcaDigestCalculatorProviderBuilder
use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use std::io
use std::security

interface JcaITSContentSigner {

    public func setProvider(provider: Provider): Builder {
    this.helper = new ProviderJcaJceHelper(provider)
    return this
    }

    public func build(privateKey: PrivateKey): JcaITSContentSigner {
    return new JcaITSContentSigner((ECPrivateKey)privateKey, null, helper)
    }

    public func getOutputStream(): OutputStream {
    return digest.getOutputStream()
    }

    public func getSignature(): Array<Int8> {
    let clientCertDigest: Array<Int8> = digest.getDigest()
    var signature: Signature
    try        {
            signature = helper.createSignature(signer);
            signature.initSign(privateKey);
            signature.update(clientCertDigest, 0, clientCertDigest.size);
            signature.update(parentDigest, 0, parentDigest.size);
            return signature.sign();
        }
    catch (Exception e)        {
            throw new RuntimeException(e.getMessage(), e);
        }
    }

    public func getAssociatedCertificate(): ITSCertificate {
    return signerCert
    }

    public func getAssociatedCertificateDigest(): Array<Int8> {
    return Arrays.clone(parentDigest)
    }

    public func getDigestAlgorithm(): AlgorithmIdentifier {
    return digestAlgo
    }

    public func getCurveID(): ASN1ObjectIdentifier {
    return curveID
    }

    public func isForSelfSigning(): Bool {
    return parentData == null
    }

}