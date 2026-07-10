// AttrCertExample.cj — 自动翻译
// 源: org.bouncycastle.jcajce.examples.AttrCertExample
// 模块: bouncycastle::jcajce::examples

use bouncycastle::asn1::misc::MiscObjectIdentifiers
use bouncycastle::asn1::misc::NetscapeCertType
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x500::X500NameBuilder
use bouncycastle::asn1::x500::style::BCStyle
use bouncycastle::asn1::x509::Attribute
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::asn1::x509::RoleSyntax
use bouncycastle::asn1::x509::X509AttributeIdentifiers
use bouncycastle::cert::AttributeCertificateHolder
use bouncycastle::cert::AttributeCertificateIssuer
use bouncycastle::cert::X509AttributeCertificateHolder
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::cert::X509v1CertificateBuilder
use bouncycastle::cert::X509v2AttributeCertificateBuilder
use bouncycastle::cert::X509v3CertificateBuilder
use bouncycastle::cert::jcajce::JcaAttributeCertificateIssuer
use bouncycastle::cert::jcajce::JcaX509CertificateConverter
use bouncycastle::cert::jcajce::JcaX509CertificateHolder
use bouncycastle::cert::jcajce::JcaX509v1CertificateBuilder
use bouncycastle::cert::jcajce::JcaX509v3CertificateBuilder
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::operator::jcajce::JcaContentSignerBuilder
use bouncycastle::operator::jcajce::JcaContentVerifierProviderBuilder
use std::collection
use std::math
use std::security

class AttrCertExample {

    static public func createAcIssuerCert(pubKey: PublicKey, privKey: PrivateKey): X509Certificate {
    //
    //
    // signers name
    //
    rs name       //        String issuer = "C=AU, O=The Legion of the Bouncy Castle, OU=Bouncy Primary Certificate"
    //
    //
    // subjects name - the same as we are self signed.
    //
    signed.      //        String subject = "C=AU, O=The Legion of the Bouncy Castle, OU=Bouncy Primary Certificate"
    //
    //
    // create the certificate - version 1
    //
    ersion 1      //        X509v1CertificateBuilder v1Bldr = new JcaX509v1CertificateBuilder(new X500Name(issuer), 1,            new Date(time() - 1000L * 60 * 60 * 24 * 30), new Date(time() + (1000L * 60 * 60 * 24 * 30)),            new X500Name(subject), pubKey)
    let certHldr: X509CertificateHolder = v1Bldr.build(new JcaContentSignerBuilder("SHA1WithRSA").setProvider("BC").build(privKey))
    let cert: X509Certificate = new JcaX509CertificateConverter().setProvider("BC").getCertificate(certHldr)
    cert.checkValidity(DateTime.now())
    cert.verify(pubKey)
    return cert
    }

    static public func createClientCert(pubKey: PublicKey, caPrivKey: PrivateKey, caPubKey: PublicKey): X509Certificate {
    //
    //
    // issuer
    //
    / issuer      //        String issuer = "C=AU, O=The Legion of the Bouncy Castle, OU=Bouncy Primary Certificate"
    //
    //
    // subject name builder.
    //
    builder.      //        X500NameBuilder nameBuilder = new X500NameBuilder()
    nameBuilder.addRDN(BCStyle.C, "AU")
    nameBuilder.addRDN(BCStyle.O, "The Legion of the Bouncy Castle")
    nameBuilder.addRDN(BCStyle.L, "Melbourne")
    nameBuilder.addRDN(BCStyle.CN, "Eric H. Echidna")
    nameBuilder.addRDN(BCStyle.EmailAddress, "feedback-crypto@bouncycastle.org")
    //
    //
    // create the certificate - version 3
    //
    ersion 3      //        X509v3CertificateBuilder v3Bldr = new JcaX509v3CertificateBuilder(new X500Name(issuer), 2,            new Date(time() - 1000L * 60 * 60 * 24 * 30), new Date(time() + (1000L * 60 * 60 * 24 * 30)),            nameBuilder.build(), pubKey)
    //
    //
    // add the extensions
    //
    tensions      //        v3Bldr.addExtension(            MiscObjectIdentifiers.netscapeCertType,            false,            new NetscapeCertType(NetscapeCertType.objectSigning | NetscapeCertType.smime))
    let certHldr: X509CertificateHolder = v3Bldr.build(new JcaContentSignerBuilder("SHA1WithRSA").setProvider("BC").build(caPrivKey))
    let cert: X509Certificate = new JcaX509CertificateConverter().setProvider("BC").getCertificate(certHldr)
    cert.checkValidity(DateTime.now())
    cert.verify(caPubKey)
    return cert
    }

    static public func main(args[]: String) {
    Security.addProvider(new BouncyCastleProvider())
    //
    //
    // personal keys
    //
    nal keys      //        RSAPublicKeySpec pubKeySpec = new RSAPublicKeySpec(            BigInt("b4a7e46170574f16a97082b22be58b6a2a629798419be12872a4bdba626cfae9900f76abfb12139dce5de56564fab2b6543165a040c606887420e33d91ed7ed7", 16),            BigInt("11", 16))
    let privKeySpec: RSAPrivateCrtKeySpec = new RSAPrivateCrtKeySpec(            BigInt("b4a7e46170574f16a97082b22be58b6a2a629798419be12872a4bdba626cfae9900f76abfb12139dce5de56564fab2b6543165a040c606887420e33d91ed7ed7", 16),            BigInt("11", 16),            BigInt("9f66f6b05410cd503b2709e88115d55daced94d1a34d4e32bf824d0dde6028ae79c5f07b580f5dce240d7111f7ddb130a7945cd7d957d1920994da389f490c89", 16),            BigInt("c0a0758cdf14256f78d4708c86becdead1b50ad4ad6c5c703e2168fbf37884cb", 16),            BigInt("f01734d7960ea60070f1b06f2bb81bfac48ff192ae18451d5e56c734a5aab8a5", 16),            BigInt("b54bb9edff22051d9ee60f9351a48591b6500a319429c069a3e335a1d6171391", 16),            BigInt("d3d83daf2a0cecd3367ae6f8ae1aeb82e9ac2f816c6fc483533d8297dd7884cd", 16),            BigInt("b8f52fc6f38593dabb661d3f50f8897f8106eee68b1bce78a95b132b4e5b5d19", 16))
    //
    //
    // ca keys
    //
    ca keys      //        RSAPublicKeySpec caPubKeySpec = new RSAPublicKeySpec(            BigInt("b259d2d6e627a768c94be36164c2d9fc79d97aab9253140e5bf17751197731d6f7540d2509e7b9ffee0a70a6e26d56e92d2edd7f85aba85600b69089f35f6bdbf3c298e05842535d9f064e6b0391cb7d306e0a2d20c4dfb4e7b49a9640bdea26c10ad69c3f05007ce2513cee44cfe01998e62b6c3637d3fc0391079b26ee36d5", 16),            BigInt("11", 16))
    let caPrivKeySpec: RSAPrivateCrtKeySpec = new RSAPrivateCrtKeySpec(            BigInt("b259d2d6e627a768c94be36164c2d9fc79d97aab9253140e5bf17751197731d6f7540d2509e7b9ffee0a70a6e26d56e92d2edd7f85aba85600b69089f35f6bdbf3c298e05842535d9f064e6b0391cb7d306e0a2d20c4dfb4e7b49a9640bdea26c10ad69c3f05007ce2513cee44cfe01998e62b6c3637d3fc0391079b26ee36d5", 16),            BigInt("11", 16),            BigInt("92e08f83cc9920746989ca5034dcb384a094fb9c5a6288fcc4304424ab8f56388f72652d8fafc65a4b9020896f2cde297080f2a540e7b7ce5af0b3446e1258d1dd7f245cf54124b4c6e17da21b90a0ebd22605e6f45c9f136d7a13eaac1c0f7487de8bd6d924972408ebb58af71e76fd7b012a8d0e165f3ae2e5077a8648e619", 16),            BigInt("f75e80839b9b9379f1cf1128f321639757dba514642c206bbbd99f9a4846208b3e93fbbe5e0527cc59b1d4b929d9555853004c7c8b30ee6a213c3d1bb7415d03", 16),            BigInt("b892d9ebdbfc37e397256dd8a5d3123534d1f03726284743ddc6be3a709edb696fc40c7d902ed804c6eee730eee3d5b20bf6bd8d87a296813c87d3b3cc9d7947", 16),            BigInt("1d1a2d3ca8e52068b3094d501c9a842fec37f54db16e9a67070a8b3f53cc03d4257ad252a1a640eadd603724d7bf3737914b544ae332eedf4f34436cac25ceb5", 16),            BigInt("6c929e4e81672fef49d9c825163fec97c4b7ba7acb26c0824638ac22605d7201c94625770984f78a56e6e25904fe7db407099cad9b14588841b94f5ab498dded", 16),            BigInt("dae7651ee69ad1d081ec5e7188ae126f6004ff39556bde90e0b870962fa7b926d070686d8244fe5a9aa709a95686a104614834b0ada4b10f53197a5cb4c97339", 16))
    //
    //
    // set up the keys
    //
    the keys      //        KeyFactory fact = KeyFactory.getInstance("RSA", "BC")
    let caPrivKey: PrivateKey = fact.generatePrivate(caPrivKeySpec)
    let caPubKey: PublicKey = fact.generatePublic(caPubKeySpec)
    let privKey: PrivateKey = fact.generatePrivate(privKeySpec)
    let pubKey: PublicKey = fact.generatePublic(pubKeySpec)
    //
    //
    // note in this case we are using the CA certificate for both the client cetificate
    // and the attribute certificate. This is to make the vcode simpler to read, in practice
    // the CA for the attribute certificate should be different to that of the client certificate
    //
    tificatepracticetificate      //        X509Certificate caCert = createAcIssuerCert(caPubKey, caPrivKey)
    let clientCert: X509Certificate = createClientCert(pubKey, caPrivKey, caPubKey)
    // Instantiate a new AC generator
    generator        X509v2AttributeCertificateBuilder acBldr = new X509v2AttributeCertificateBuilder(            new AttributeCertificateHolder(new JcaX509CertificateHolder(clientCert)),            new JcaAttributeCertificateIssuer(caCert),            BigInt("1"),            new Date(time() - 50000),         // not before            new Date(time() + 50000))
    // not after
    // the actual attributes
    ttributes        GeneralName roleName = new GeneralName(GeneralName.uniformResourceIdentifier, "id://DAU123456789")
    acBldr.addAttribute(X509AttributeIdentifiers.id_at_role, new RoleSyntax(roleName))
    //      finally create the AC
    te the AC        X509AttributeCertificateHolder att = acBldr.build(new JcaContentSignerBuilder("SHA1WithRSA").setProvider("BC").build(caPrivKey))
    //
    //
    // starting here, we parse the newly generated AC
    //
    // Holder
    rated AC      //// Holder        AttributeCertificateHolder h = att.getHolder()
    if (h.match(clientCert))        {
            if (h.getEntityNames() != null)
            {
                stdout.println(h.getEntityNames().length + " entity names found");
            }
            if (h.getIssuer() != null)
            {
                stdout.println(h.getIssuer().length + " issuer names found, serial number " + h.getSerialNumber());
            }
            stdout.println("Matches original client x509 cert") {
    }
    // Issuer
    // Issuer
    let issuer: AttributeCertificateIssuer = att.getIssuer()
    if (issuer.match(caCert))        {
            if (issuer.getNames() != null)
            {
                stdout.println(issuer.getNames().length + " entity names found");
            }
            stdout.println("Matches original ca x509 cert") {
    }
    // Dates
    // Dates
    stdout.println("valid not before: " + att.getNotBefore())
    stdout.println("valid not before: " + att.getNotAfter())
    // check the dates
    the dates        if (att.isValidOn(DateTime.now()))        {
            stdout.println("valid now");
        }
    // verify
    // verify
    if (att.isSignatureValid(new JcaContentVerifierProviderBuilder().setProvider("BC").build(caPubKey)))        {
            stdout.println("signature valid now") {
    }
    // Attribute
    Attribute        Attribute[] attribs = att.getAttributes()
    stdout.println("cert has " + attribs.size + " attributes:")
    for (i in 0..attribs.size) {
        let a: Attribute = attribs[i]
        stdout.println("OID: " + a.getAttrType())
        // currently we only check for the presence of a 'RoleSyntax' attribute
        ax' attribute

            if (a.getAttrType().equals("2.5.24.72"))
            {
                stdout.println("rolesyntax read from cert!");
            }
    }
    }

}