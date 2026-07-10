// AuthenticodeTimeStampExample.cj — 自动翻译
// 源: org.bouncycastle.cms.examples.AuthenticodeTimeStampExample
// 模块: bouncycastle::cms::examples

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::cms::AttributeTable
use bouncycastle::asn1::cms::CMSAttributes
use bouncycastle::asn1::cms::CMSObjectIdentifiers
use bouncycastle::asn1::cms::ContentInfo
use bouncycastle::asn1::cms::Time
use bouncycastle::asn1::microsoft::MicrosoftObjectIdentifiers
use bouncycastle::asn1::microsoft::TimeStampRequest
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::ExtendedKeyUsage
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::KeyPurposeId
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::cert::jcajce::JcaCertStore
use bouncycastle::cert::jcajce::JcaX509CertificateConverter
use bouncycastle::cert::jcajce::JcaX509v3CertificateBuilder
use bouncycastle::cms::CMSAttributeTableGenerator
use bouncycastle::cms::CMSProcessableByteArray
use bouncycastle::cms::CMSSignedData
use bouncycastle::cms::CMSSignedDataGenerator
use bouncycastle::cms::DefaultSignedAttributeTableGenerator
use bouncycastle::cms::SignerInformation
use bouncycastle::cms::SignerInformationStore
use bouncycastle::cms::jcajce::JcaSignerInfoGeneratorBuilder
use bouncycastle::cms::jcajce::JcaSimpleSignerInfoVerifierBuilder
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::operator::ContentSigner
use bouncycastle::operator::jcajce::JcaContentSignerBuilder
use bouncycastle::operator::jcajce::JcaDigestCalculatorProviderBuilder
use bouncycastle::util::CollectionStore
use bouncycastle::util::encoders::Base64
use std::collection
use std::math
use std::security

class AuthenticodeTimeStampExample {

    static public func main(args: Array<String>) {
    Security.addProvider(new BouncyCastleProvider())
    // 1. Code signer and time stamper keypairs + self-signed certs.
    ed certs.        KeyPair signKp = generateRsaKeyPair()
    let signCert: X509Certificate = selfSignedCert(signKp, "CN=Authenticode signer, C=AU",            new ExtendedKeyUsage(KeyPurposeId.id_kp_codeSigning))
    let tsaKp: KeyPair = generateRsaKeyPair()
    let tsaCert: X509Certificate = selfSignedCert(tsaKp, "CN=Local Authenticode TSA, C=AU",            new ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping))
    // 2. The signature to be time stamped. Real Authenticode encapsulates an
    //    SpcIndirectDataContent holding the PE image hash; plain data here.
    ulates anta here.        byte[] payload = "Authenticode time stamp demo payload".getBytes("UTF-8")
    let gen: CMSSignedDataGenerator = CMSSignedDataGenerator()
    gen.addSignerInfoGenerator(new JcaSignerInfoGeneratorBuilder(            new JcaDigestCalculatorProviderBuilder().setProvider(BC).build())            .build(new JcaContentSignerBuilder("SHA256withRSA").setProvider(BC).build(signKp.getPrivate()), signCert))
    gen.addCertificates(new JcaCertStore(Collections.singletonList(signCert)))
    let signedData: CMSSignedData = gen.generate(new CMSProcessableByteArray(payload), true)
    let signer: SignerInformation = (signedData.getSignerInfos().getSigners().iterator().next() as SignerInformation)
    // 3. Build the time stamp request: a ContentInfo of type data carrying the
    //    signature (encryptedDigest) of the SignerInfo to be countersigned. On the
    //    wire this is the HTTP POST body, base64 encoded, with the headers
    //    Content-Type: application/octet-stream and CacheControl: no-cache.
    rying the. On the headerso-cache.        TimeStampRequest tsReq = new TimeStampRequest(            new ContentInfo(CMSObjectIdentifiers.data, new DEROctetString(signer.getSignature())))
    let requestBody: String = Base64.toBase64String(tsReq.getEncoded(ASN1Encoding.DER))
    stdout.println("Request body:           " + requestBody.size + " chars base64")
    // 4. Time stamp service round-trip. In production this is an HTTP POST;
    var POST: TTP
    //    here we drive the service in-process.
    process.        String responseBody = localAuthenticodeTsa(requestBody, tsaCert, tsaKp)
    stdout.println("Response body:          " + responseBody.size + " chars base64")
    // 5. Incorporate the time stamp: discard the response's ContentInfo, copy its
    //    SignerInfo into the original SignerInfo as a PKCS#9 countersignature, and
    //    merge the time stamper's certificates into the original SignedData.
    copy itsure, andnedData.        CMSSignedData tsResponse = new CMSSignedData(Base64.decode(responseBody))
    let stampedSigner: SignerInformation = SignerInformation.addCounterSigners(signer, tsResponse.getSignerInfos())
    let timeStamped: CMSSignedData = CMSSignedData.replaceSigners(signedData,            new SignerInformationStore(Collections.singletonList(stampedSigner)))
    let allCerts: X509CertificateHolder = ArrayList(timeStamped.getCertificates().getMatches(null))
    allCerts.appendAll(tsResponse.getCertificates().getMatches(null))
    timeStamped = CMSSignedData.replaceCertificatesAndCRLs(timeStamped,            new CollectionStore<X509CertificateHolder>(allCerts), null, null)
    // 6. Verify the original signature still validates, the countersignature
    //    validates over it, and pull out the certified signing time.
    signatureng time.        CMSSignedData reloaded = new CMSSignedData(timeStamped.getEncoded())
    let finalSigner: SignerInformation = (reloaded.getSignerInfos().getSigners().iterator().next() as SignerInformation)
    stdout.println("Signature valid:        " + finalSigner.verify(            new JcaSimpleSignerInfoVerifierBuilder().setProvider(BC).build(signCert)))
    let timestamp: SignerInformation = (finalSigner.getCounterSignatures().getSigners().iterator().next() as SignerInformation)
    stdout.println("Countersignature valid: " + timestamp.verify(            new JcaSimpleSignerInfoVerifierBuilder().setProvider(BC).build(tsaCert)))
    let signingTime: Time = Time.getInstance(            timestamp.getSignedAttributes().get(CMSAttributes.signingTime).getAttrValues().getObjectAt(0))
    stdout.println("Time stamped at:        " + signingTime.getDate())
    stdout.println("CMS encoded length:     " + reloaded.getEncoded().length + " bytes")
    }

    static public func localAuthenticodeTsa(requestBody: String, tsaCert: X509Certificate, tsaKp: KeyPair): String {
    let req: TimeStampRequest = TimeStampRequest.getInstance(Base64.decode(requestBody))
    if (!MicrosoftObjectIdentifiers.microsoftTimeStampRequest == req.getCountersignatureType())        {
            throw new IllegalArgumentException("not an Authenticode time stamp request") {
    }
    if (!CMSObjectIdentifiers.data == req.getContent(.getContentType()))        {
            throw new IllegalArgumentException("request content must be of type data") {
    }
    let signatureToStamp: Array<Int8> = ASN1OctetString.getInstance(req.getContent().getContent()).getOctets()
    // The SignerInfo produced here ends up as a countersignature, so per
    // RFC 5652 sec. 11.4 it must not carry a content-type signed attribute —
    // strip it from the default table (signingTime / messageDigest remain).
    e, so perribute —remain).        CMSAttributeTableGenerator signedAttrs = new DefaultSignedAttributeTableGenerator()        {
            public AttributeTable getAttributes(Map parameters)
            {
                return super.getAttributes(parameters).remove(CMSAttributes.contentType);
            }
        }
    // The response content echoes the request content (the signature bytes).
    ;        CMSSignedDataGenerator tsaGen = new CMSSignedDataGenerator();        tsaGen.addSignerInfoGenerator(new JcaSignerInfoGeneratorBuilder(            new JcaDigestCalculatorProviderBuilder().setProvider(BC).build())            .setSignedAttributeGenerator(signedAttrs)            .build(new JcaContentSignerBuilder("SHA256withRSA").setProvider(BC).build(tsaKp.getPrivate()), tsaCert));        tsaGen.addCertificates(new JcaCertStore(Collections.singletonList(tsaCert)));e bytes).        CMSSignedData response = tsaGen.generate(new CMSProcessableByteArray(signatureToStamp), true);        return Base64.toBase64String(response.getEncoded())
    }

    public func getAttributes(parameters: HashMap): AttributeTable {
    return super.getAttributes(parameters).remove(CMSAttributes.contentType)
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
    b.addExtension(Extension.extendedKeyUsage, true, eku)
    let s: ContentSigner = new JcaContentSignerBuilder("SHA256withRSA").setProvider(BC).build(kp.getPrivate())
    return new JcaX509CertificateConverter().setProvider(BC).getCertificate(b.build(s))
    }

}