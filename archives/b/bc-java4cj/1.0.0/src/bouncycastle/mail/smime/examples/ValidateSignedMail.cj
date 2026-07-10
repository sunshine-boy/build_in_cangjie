// ValidateSignedMail.cj — 自动翻译
// 源: org.bouncycastle.mail.smime.examples.ValidateSignedMail
// 模块: bouncycastle::mail::smime::examples

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::NameConstraints
use bouncycastle::cert::jcajce::JcaX509ExtensionUtils
use bouncycastle::cms::SignerInformation
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::mail::smime::validator::SignedMailValidator
use bouncycastle::pkix::jcajce::PKIXCertPathReviewer
use bouncycastle::pkix::util::ErrorBundle
use javax::mail::Session
use javax::mail::internet::MimeMessage
use javax::security::auth::x500::X500Principal
use std::collection
use std::io
use std::security

class ValidateSignedMail {

    static public func main(args: Array<String>) {
    Security.addProvider(new BouncyCastleProvider())
    //
    //
    // Get a Session object with the default properties.
    //
    perties.      //        Properties props = System.getProperties()
    let session: Session = Session.getDefaultInstance(props, null)
    // read message
    d message        MimeMessage msg = new MimeMessage(session, new FileInputStream("signed.message"))
    // create PKIXparameters
    arameters        PKIXParameters param
    if (useCaCerts)        {
            KeyStore caCerts = KeyStore.getInstance("JKS");
            String javaHome = env("java.home");
            caCerts.load(
                    new FileInputStream(javaHome + "/lib/security/cacerts"),
                    "changeit".toCharArray());

            param = new PKIXParameters(caCerts) {
    }
    else        {
            // load trustanchors from files (here we only load one)
            Set trustanchors = new HashSet();
            TrustAnchor trust = getTrustAnchor("trustanchor");

            // create a dummy trustanchor if we can not find any trustanchor. so
            // we can still try to validate the message
            if (trust == null)
            {
                stdout
                        .println("no trustanchor file found, using a dummy trustanchor");
                trust = getDummyTrustAnchor();
            }
            trustanchors.append(trust);

            param = new PKIXParameters(trustanchors);
        }
    // load one ore more crls from files (here we only load one crl)
    one crl)        List crls = new ArrayList();        X509CRL crl = loadCRL("crl.file");        if (crl != null)        {
            crls.append(crl);
        }
    // add crls and enable revocation checking
    // or disable revocation checking
    // param.setRevocationEnabled(false);
    let certStore: CertStore = CertStore.getInstance("Collection",                new CollectionCertStoreParameters(crls), "BC"); checking        param.addCertStore(certStore);        param.setRevocationEnabled(true); checking(false);        verifySignedMail(msg, param)
    }

    static public func verifySignedMail(msg: MimeMessage, param: PKIXParameters) {
    // set locale for the output
    e output        Locale loc = Locale.ENGLISH
    // Locale loc = Locale.GERMAN;
    .GERMAN
    // validate signatures
    ignatures        SignedMailValidator validator = new SignedMailValidator(msg, param)
    // iterate over all signatures and print results
    t results        Iterator it = validator.getSignerInformationStore().getSigners().iterator()
    while (it.hasNext())        {
            SignerInformation signer = (SignerInformation) it.next();
            SignedMailValidator.ValidationResult result = validator
                    .getValidationResult(signer);
            if (result.isValidSignature())
            {
                ErrorBundle errMsg = new ErrorBundle(RESOURCE_NAME,
                        "SignedMailValidator.sigValid");
                errMsg.setClassLoader(SignedMailValidator.class.getClassLoader());
                stdout.println(errMsg.getText(loc));
            }
            else
            {
                ErrorBundle errMsg = new ErrorBundle(RESOURCE_NAME,
                        "SignedMailValidator.sigInvalid");
                errMsg.setClassLoader(SignedMailValidator.class.getClassLoader());
                stdout.println(errMsg.getText(loc));
                // print errors
                stdout.println("Errors:");
                Iterator errorsIt = result.getErrors().iterator();
                while (errorsIt.hasNext())
                {
                    ErrorBundle errorMsg = (ErrorBundle) errorsIt.next();
                    if (dbgLvl == DETAIL)
                    {
                        stdout.println("\t\t" + errorMsg.getDetail(loc));
                    }
                    else
                    {
                        stdout.println("\t\t" + errorMsg.getText(loc));
                    }
                }
            }
            if (!result.getNotifications().isEmpty())
            {
                stdout.println("Notifications:");
                Iterator notIt = result.getNotifications().iterator();
                while (notIt.hasNext())
                {
                    ErrorBundle notMsg = (ErrorBundle) notIt.next();
                    if (dbgLvl == DETAIL)
                    {
                        stdout.println("\t\t" + notMsg.getDetail(loc));
                    }
                    else
                    {
                        stdout.println("\t\t" + notMsg.getText(loc));
                    }
                }
            }
            PKIXCertPathReviewer review = result.getCertPathReview();
            if (review != null)
            {
                if (review.isValidCertPath())
                {
                    stdout.println("Certificate path valid");
                }
                else
                {
                    stdout.println("Certificate path invalid");
                }

                stdout.println("\nCertificate path validation results:");
                // global errors
                stdout.println("Errors:");
                Iterator errorsIt = review.getErrors(-1).iterator();
                while (errorsIt.hasNext())
                {
                    ErrorBundle errorMsg = (ErrorBundle) errorsIt.next();
                    if (dbgLvl == DETAIL)
                    {
                        stdout.println("\t\t" + errorMsg.getDetail(loc));
                    }
                    else
                    {
                        stdout.println("\t\t" + errorMsg.getText(loc));
                    }
                }

                stdout.println("Notifications:");
                Iterator notificationsIt = review.getNotifications(-1)
                        .iterator();
                while (notificationsIt.hasNext())
                {
                    ErrorBundle noteMsg = (ErrorBundle) notificationsIt.next();
                    stdout.println("\t" + noteMsg.getText(loc));
                }

                // per certificate errors and notifications
                Iterator certIt = review.getCertPath().getCertificates()
                        .iterator();
                int i = 0;
                while (certIt.hasNext())
                {
                    X509Certificate cert = (X509Certificate) certIt.next();
                    stdout.println("\nCertificate " + i + "\n========");
                    stdout.println("Issuer: "
                            + cert.getIssuerDN().getName());
                    stdout.println("Subject: "
                            + cert.getSubjectDN().getName());

                    // errors
                    stdout.println("\tErrors:");
                    errorsIt = review.getErrors(i).iterator();
                    while (errorsIt.hasNext())
                    {
                        ErrorBundle errorMsg = (ErrorBundle) errorsIt.next();
                        if (dbgLvl == DETAIL)
                        {
                            stdout
                                    .println("\t\t" + errorMsg.getDetail(loc));
                        }
                        else
                        {
                            stdout.println("\t\t" + errorMsg.getText(loc));
                        }
                    }

                    // notifications
                    stdout.println("\tNotifications:");
                    notificationsIt = review.getNotifications(i).iterator();
                    while (notificationsIt.hasNext())
                    {
                        ErrorBundle noteMsg = (ErrorBundle) notificationsIt
                                .next();
                        if (dbgLvl == DETAIL)
                        {
                            stdout.println("\t\t" + noteMsg.getDetail(loc));
                        }
                        else
                        {
                            stdout.println("\t\t" + noteMsg.getText(loc)) {
        }
                    }

                    i++;
                }
            }
    }
    }

    static public func getTrustAnchor(trustcert: String): TrustAnchor {
    let cert: X509Certificate = loadCert(trustcert)
    if (cert == null) {
        return null
    }
    var nameConstraints: Array<Int8>? = null
    let ncExtValue: Array<Int8> = cert.getExtensionValue(Extension.nameConstraints.getId())
    if (ncExtValue != null)        {
            NameConstraints nc = NameConstraints.getInstance(JcaX509ExtensionUtils.parseExtensionValue(ncExtValue));
            nameConstraints = nc.getEncoded(ASN1Encoding.DER) {
    }
    return TrustAnchor(cert, nameConstraints)
    }

    static public func loadCert(certfile: String): X509Certificate {
    var cert: X509Certificate? = null
    try        {
            InputStream in = new FileInputStream(certfile);

            CertificateFactory cf = CertificateFactory.getInstance("X.509",
                    "BC");
            cert = (X509Certificate) cf.generateCertificate(in);
        }
    catch (Exception e)        {
            stdout.println("certfile \"" + certfile
                    + "\" not found - classpath is "
                    + env("java.class.path"));
        }
    return cert
    }

    static public func loadCRL(crlfile: String): X509CRL {
    var crl: X509CRL? = null
    try        {
            InputStream in = new FileInputStream(crlfile);

            CertificateFactory cf = CertificateFactory.getInstance("X.509",
                    "BC");
            crl = (X509CRL) cf.generateCRL(in);
        }
    catch (Exception e)        {
            stdout.println("crlfile \"" + crlfile
                    + "\" not found - classpath is "
                    + env("java.class.path"));
        }
    return crl
    }

    static public func getDummyTrustAnchor(): TrustAnchor {
    let principal: X500Principal = X500Principal("CN=Dummy Trust Anchor")
    let kpg: KeyPairGenerator = KeyPairGenerator.getInstance("RSA", "BC")
    kpg.initialize(1024, Random())
    let trustPubKey: PublicKey = kpg.generateKeyPair().getPublic()
    return TrustAnchor(principal, trustPubKey, null)
    }

}