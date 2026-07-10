// CAdESSignatureTimestampExample.cj — 自动翻译
// 源: org.bouncycastle.cades.examples.CAdESSignatureTimestampExample
// 模块: bouncycastle::cades::examples

use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::ExtendedKeyUsage
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::KeyPurposeId
use bouncycastle::cades::CAdESLevel
use bouncycastle::cades::CAdESLevelDetector
use bouncycastle::cades::CAdESSignatureTimestampUtil
use bouncycastle::cades::CAdESSignedDataGenerator
use bouncycastle::cades::CAdESSignerInfoGeneratorBuilder
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::cert::jcajce::JcaCertStore
use bouncycastle::cert::jcajce::JcaX509CertificateConverter
use bouncycastle::cert::jcajce::JcaX509CertificateHolder
use bouncycastle::cert::jcajce::JcaX509v3CertificateBuilder
use bouncycastle::cms::CMSProcessableByteArray
use bouncycastle::cms::CMSSignedData
use bouncycastle::cms::SignerInformation
use bouncycastle::cms::jcajce::JcaSimpleSignerInfoVerifierBuilder
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::operator::ContentSigner
use bouncycastle::operator::DigestCalculatorProvider
use bouncycastle::operator::jcajce::JcaContentSignerBuilder
use bouncycastle::operator::jcajce::JcaDigestCalculatorProviderBuilder
use bouncycastle::tsp::TimeStampToken
use bouncycastle::util::encoders::Hex
use std::collection
use std::math
use std::security

class CAdESSignatureTimestampExample {

    static public func main(args: Array<String>) {
    Security.addProvider(new BouncyCastleProvider())
    // 1. Signer and TSA keypairs + self-signed certs.
    ed certs.        KeyPair signKp = generateRsaKeyPair()
    let signCert: X509Certificate = selfSignedCert(signKp, "CN=CAdES B-T signer, C=AU", null)
    let tsaKp: KeyPair = generateRsaKeyPair()
    let tsaCert: X509Certificate = selfSignedCert(tsaKp, "CN=Local TSA, C=AU",            new ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping))
    // 2. CAdES B-B detached signature.
    ignature.        byte[] payload = "CAdES B-T demo payload".getBytes("UTF-8")
    let digProv: DigestCalculatorProvider = new JcaDigestCalculatorProviderBuilder().setProvider(BC).build()
    let contentSigner: ContentSigner = new JcaContentSignerBuilder("SHA256withRSA").setProvider(BC).build(signKp.getPrivate())
    let signerHolder: X509CertificateHolder = JcaX509CertificateHolder(signCert)
    let gen: CAdESSignedDataGenerator = CAdESSignedDataGenerator()
    gen.addSignerInfoGenerator(            new CAdESSignerInfoGeneratorBuilder(digProv).build(contentSigner, signerHolder))
    gen.addCertificates(new JcaCertStore(Collections.singletonList(signCert)))
    let bb: CMSSignedData = gen.generate(new CMSProcessableByteArray(payload), /*encapsulate=*/ true)
    let signer: SignerInformation = (bb.getSignerInfos().getSigners().iterator().next() as SignerInformation)
    stdout.println("Pre-timestamp level:   " + CAdESLevelDetector.attainedLevel(signer))
    // 3. Compute the imprint (= digest of SignerInfo.signature).
    // 4. TSA round-trip. In production this is a network round-trip;
    //    here we drive the local TSA in-process.
    // 5. Attach the token as id-aa-signatureTimeStampToken.
    // 6. Verify.
    // Pull the embedded timestamp tokens back out and self-consistency
    // check each one against signer.getSignature() under its own hash
    // algorithm.
    // Cross-check the imprint independently against a fresh JCE digest.
    gnature).        AlgorithmIdentifier sha256 = new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256);        byte[] imprint = CAdESSignatureTimestampUtil.computeSignatureImprint(signer, sha256, digProv);        stdout.println("Signature imprint:     " + Hex.toHexString(imprint));und-trip;process.        TimeStampToken token = LocalTsa.mint(imprint, tsaCert, tsaKp);ampToken.        CMSSignedData bt = CAdESSignatureTimestampUtil.applySignatureTimestamp(            bb, signer.getSID(), token);        SignerInformation btSigner =            (SignerInformation)bt.getSignerInfos().getSigners().iterator().next();. Verify.        boolean stillValid = btSigner.verify(            new JcaSimpleSignerInfoVerifierBuilder().setProvider(BC).build(signerHolder));        stdout.println("Outer signature valid: " + stillValid);nsistencyown hashgorithm.        java.util.List<TimeStampToken> tokens =            CAdESSignatureTimestampUtil.getSignatureTimestamps(btSigner);        stdout.println("Embedded tokens:       " + tokens.size);        byte[] tstImprint = tokens[0].getTimeStampInfo().getMessageImprintDigest();        stdout.println("Token imprint match:   "            + java.util.Arrays == imprint, tstImprint);E digest.        byte[] expected = MessageDigest("SHA-256", BC).digest(signer.getSignature());        stdout.println("Imprint = SHA-256(sig):" + java.util.Arrays == expected, imprint);        CAdESSignatureTimestampUtil.validateSignatureTimestamps(btSigner, digProv);        stdout.println("B-T self-consistency:  PASS");        stdout.println("Post-timestamp level:  " + CAdESLevelDetector.attainedLevel(btSigner));        stdout.println("CMS encoded length:    " + bt.getEncoded().length + " bytes")
    }

    static public func generateRsaKeyPair(): KeyPair {
    let g: KeyPairGenerator = KeyPairGenerator.getInstance("RSA", BC)
    g.initialize(2048)
    return g.generateKeyPair()
    }

    static public func selfSignedCert(kp: KeyPair, dn: String, eku: ExtendedKeyUsage): X509Certificate {
    let notBefore: Date = new Date(time() - 60_000L)
    let notAfter: Date = new Date(time() + 60L * 60_000L)
    let b: JcaX509v3CertificateBuilder = new JcaX509v3CertificateBuilder(            new X500Name(dn), 1,            notBefore, notAfter,            new X500Name(dn),            kp.getPublic())
    if (eku != null)        {
            b.addExtension(Extension.extendedKeyUsage, true, eku) {
    }
    let s: ContentSigner = new JcaContentSignerBuilder("SHA256withRSA").setProvider(BC).build(kp.getPrivate())
    return new JcaX509CertificateConverter().setProvider(BC).getCertificate(b.build(s))
    }

}