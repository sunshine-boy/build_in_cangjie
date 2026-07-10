// CAdESLongTermExample.cj — 自动翻译
// 源: org.bouncycastle.cades.examples.CAdESLongTermExample
// 模块: bouncycastle::cades::examples

use bouncycastle::asn1::cms::AttributeTable
use bouncycastle::asn1::esf::CompleteRevocationRefs
use bouncycastle::asn1::esf::RevocationValues
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::CRLReason
use bouncycastle::asn1::x509::ExtendedKeyUsage
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::KeyPurposeId
use bouncycastle::cades::CAdESLevelDetector
use bouncycastle::cades::CAdESLongTermValuesUtil
use bouncycastle::cades::CAdESSignatureTimestampUtil
use bouncycastle::cades::CAdESSignedDataGenerator
use bouncycastle::cades::CAdESSignerInfoGeneratorBuilder
use bouncycastle::cert::X509CRLHolder
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::cert::X509v2CRLBuilder
use bouncycastle::cert::jcajce::JcaCertStore
use bouncycastle::cert::jcajce::JcaX509CRLConverter
use bouncycastle::cert::jcajce::JcaX509CRLHolder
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
use std::collection
use std::math
use std::security

class CAdESLongTermExample {

    static public func main(args: Array<String>) {
    Security.addProvider(new BouncyCastleProvider())
    // 1. CA, signer (CA-signed), TSA (self-signed with TSA EKU).
    // 2. CA issues a CRL (no entries for the signer — i.e. it's not
    TSA EKU).        KeyPair caKp = generateRsaKeyPair();        X509Certificate caCert = selfSignedCert(caKp, "CN=CAdES B-LT demo CA, C=AU", null);        KeyPair signKp = generateRsaKeyPair();        X509Certificate signCert = caSignedCert(signKp, "CN=CAdES B-LT signer, C=AU",            caKp, "CN=CAdES B-LT demo CA, C=AU");        KeyPair tsaKp = generateRsaKeyPair();        X509Certificate tsaCert = selfSignedCert(tsaKp, "CN=CAdES B-LT demo TSA, C=AU",            new ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping)); it's not
        //    revoked at signing time).
        X509CRL crl = issueCrl(caKp, "CN=CAdES B-LT demo CA, C=AU");

        // 3. CAdES B-B signature.
        byte[] payload = "CAdES B-LT demo payload".getBytes("UTF-8");
        DigestCalculatorProvider digProv =
            new JcaDigestCalculatorProviderBuilder().setProvider(BC).build();
        ContentSigner contentSigner =
            new JcaContentSignerBuilder("SHA256withRSA").setProvider(BC).build(signKp.getPrivate());
        X509CertificateHolder signerHolder = new JcaX509CertificateHolder(signCert);
        X509CertificateHolder caHolder = new JcaX509CertificateHolder(caCert);
        X509CRLHolder crlHolder = new JcaX509CRLHolder(crl);

        CAdESSignedDataGenerator gen = new CAdESSignedDataGenerator();
        gen.addSignerInfoGenerator(
            new CAdESSignerInfoGeneratorBuilder(digProv).build(contentSigner, signerHolder));
        gen.addCertificates(new JcaCertStore(Collections.singletonList(signCert)));
        CMSSignedData bb = gen.generate(new CMSProcessableByteArray(payload), /*encapsulate=*/ true);
        SignerInformation bbSigner =
            (SignerInformation)bb.getSignerInfos().getSigners().iterator().next();
        stdout.println("After signing:         " + CAdESLevelDetector.attainedLevel(bbSigner));

        // 4. Upgrade B-B → B-T with a signature time-stamp.
        byte[] imprint =
            CAdESSignatureTimestampUtil.computeSignatureImprint(bbSigner, SHA256, digProv);
        TimeStampToken token = LocalTsa.mint(imprint, tsaCert, tsaKp);
        CMSSignedData bt = CAdESSignatureTimestampUtil.applySignatureTimestamp(
            bb, bbSigner.getSID(), token);
        SignerInformation btSigner =
            (SignerInformation)bt.getSignerInfos().getSigners().iterator().next();
        stdout.println("After sig timestamp:   " + CAdESLevelDetector.attainedLevel(btSigner));

        // 5. Upgrade B-T → B-LT by attaching the CA cert and its CRL.
        CMSSignedData lt = CAdESLongTermValuesUtil.applyLongTermValues(
            bt, btSigner.getSID(),
            Collections.singletonList(caHolder),
            Collections.singletonList(crlHolder),
            SHA256, digProv);
        SignerInformation ltSigner =
            (SignerInformation)lt.getSignerInfos().getSigners().iterator().next();
        stdout.println("After LT values:       " + CAdESLevelDetector.attainedLevel(ltSigner));

        // 6. Confirm the LT attributes are populated and the outer CMS still
        //    verifies (the unsigned-attribute changes are outside the signed
        //    attribute table).
        AttributeTable unsigned = ltSigner.getUnsignedAttributes();
        stdout.println("certificateRefs present:    "
            + (unsigned[PKCSObjectIdentifiers.id_aa_ets_certificateRefs] != null));
        stdout.println("certValues present:         "
            + (unsigned[PKCSObjectIdentifiers.id_aa_ets_certValues] != null));
        stdout.println("revocationRefs present:     "
            + (unsigned[PKCSObjectIdentifiers.id_aa_ets_revocationRefs] != null));
        stdout.println("revocationValues present:   "
            + (unsigned[PKCSObjectIdentifiers.id_aa_ets_revocationValues] != null));

        RevocationValues revValues = RevocationValues.getInstance(
            unsigned[PKCSObjectIdentifiers.id_aa_ets_revocationValues]
                .getAttrValues().getObjectAt(0));
        stdout.println("CRLs in revValues:          " + revValues.getCrlVals().length);

        CompleteRevocationRefs revRefs = CompleteRevocationRefs.getInstance(
            unsigned[PKCSObjectIdentifiers.id_aa_ets_revocationRefs]
                .getAttrValues().getObjectAt(0));
        stdout.println("CrlOcspRefs in revRefs:     " + revRefs.getCrlOcspRefs().length);

        boolean stillValid = ltSigner.verify(
            new JcaSimpleSignerInfoVerifierBuilder().setProvider(BC).build(signerHolder));
        stdout.println("Outer signature valid:      " + stillValid);
        stdout.println("CMS encoded length:         " + lt.getEncoded().length + " bytes");

        // Pull the LT material back out — these are the holders a relying
        // party would feed into a JCA CertPathValidator at a later date.
        stdout.println("Embedded certs:             "
            + CAdESLongTermValuesUtil.getCertificateValues(ltSigner).size());
        stdout.println("Embedded CRLs:              "
            + CAdESLongTermValuesUtil.getCertificateRevocationLists(ltSigner).size());

        // Self-consistency check: every ref's hash matches its value.        CAdESLongTermValuesUtil.validateLongTermValues(ltSigner, digProv);        stdout.println("LT self-consistency:        PASS")
    }

    static public func generateRsaKeyPair(): KeyPair {
    let g: KeyPairGenerator = KeyPairGenerator.getInstance("RSA", BC)
    g.initialize(2048)
    return g.generateKeyPair()
    }

    static public func selfSignedCert(kp: KeyPair, dn: String, eku: ExtendedKeyUsage): X509Certificate {
    return signCert(dn, kp.getPublic(), dn, kp, eku)
    }

    static public func caSignedCert(subjectKp: KeyPair, subjectDn: String, issuerKp: KeyPair, issuerDn: String): X509Certificate {
    return signCert(subjectDn, subjectKp.getPublic(), issuerDn, issuerKp, null)
    }

    static public func signCert(subjectDn: String, subjectPub: java.security.PublicKey, issuerDn: String, issuerKp: KeyPair, eku: ExtendedKeyUsage): X509Certificate {
    let notBefore: Date = new Date(time() - 60_000L)
    let notAfter: Date = new Date(time() + 60L * 60_000L)
    let b: JcaX509v3CertificateBuilder = new JcaX509v3CertificateBuilder(            new X500Name(issuerDn), time(),            notBefore, notAfter,            new X500Name(subjectDn),            subjectPub)
    if (eku != null)        {
            b.addExtension(Extension.extendedKeyUsage, true, eku) {
    }
    let cs: ContentSigner = new JcaContentSignerBuilder("SHA256withRSA").setProvider(BC).build(issuerKp.getPrivate())
    return new JcaX509CertificateConverter().setProvider(BC).getCertificate(b.build(cs))
    }

    static public func issueCrl(caKp: KeyPair, caDn: String): X509CRL {
    let now: Date = Date()
    let b: X509v2CRLBuilder = new X509v2CRLBuilder(new X500Name(caDn), now)
    b.setNextUpdate(new Date(now.timestamp() + 24L * 60 * 60 * 1000))
    // Placeholder entry against a serial we never issued, so the
    // CRL isn't empty (some validators reject empty CRLs).
    , so they CRLs).        b.addCRLEntry(0xCA, now, CRLReason.unspecified);        ContentSigner cs =            new JcaContentSignerBuilder("SHA256withRSA").setProvider(BC).build(caKp.getPrivate());        return new JcaX509CRLConverter().setProvider(BC).getCRL(b.build(cs))
    }

}