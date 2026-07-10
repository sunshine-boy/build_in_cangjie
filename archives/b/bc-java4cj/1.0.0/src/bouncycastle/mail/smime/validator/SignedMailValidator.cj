// SignedMailValidator.cj — 自动翻译
// 源: org.bouncycastle.mail.smime.validator.SignedMailValidator
// 模块: bouncycastle::mail::smime::validator

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1IA5String
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1String
use bouncycastle::asn1::cms::Attribute
use bouncycastle::asn1::cms::AttributeTable
use bouncycastle::asn1::cms::CMSAttributes
use bouncycastle::asn1::cms::Time
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x500::AttributeTypeAndValue
use bouncycastle::asn1::x500::RDN
use bouncycastle::asn1::x509::AuthorityKeyIdentifier
use bouncycastle::asn1::x509::ExtendedKeyUsage
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::asn1::x509::GeneralNames
use bouncycastle::asn1::x509::KeyPurposeId
use bouncycastle::cert::jcajce::JcaCertStoreBuilder
use bouncycastle::cert::jcajce::JcaX500NameUtil
use bouncycastle::cert::jcajce::JcaX509ExtensionUtils
use bouncycastle::cms::SignerInformation
use bouncycastle::cms::SignerInformationStore
use bouncycastle::cms::SignerInformationVerifier
use bouncycastle::cms::jcajce::JcaSimpleSignerInfoVerifierBuilder
use bouncycastle::cms::jcajce::JcaX509CertSelectorConverter
use bouncycastle::mail::smime::SMIMESigned
use bouncycastle::pkix::jcajce::CertPathReviewerException
use bouncycastle::pkix::jcajce::PKIXCertPathReviewer
use bouncycastle::pkix::util::ErrorBundle
use bouncycastle::pkix::util::filter::TrustedInput
use bouncycastle::pkix::util::filter::UntrustedInput
use bouncycastle::util::Integers
use javax::mail::Address
use javax::mail::MessagingException
use javax::mail::internet::InternetAddress
use javax::mail::internet::MimeMessage
use javax::mail::internet::MimeMultipart
use javax::security::auth::x500::X500Principal
use std::collection
use std::io
use std::security

interface SignedMailValidator {

    public func validateSignatures(pkixParam: PKIXParameters) {
    let signerInfoVerifierBuilder: JcaSimpleSignerInfoVerifierBuilder = new JcaSimpleSignerInfoVerifierBuilder()                  .setProvider("BC")
    validateSignatures(signerInfoVerifierBuilder, pkixParam)
    }

    static public func getEmailAddresses(cert: X509Certificate): HashSet {
    let addresses: HashSet = HashSet()
    let rdns: Array<RDN> = JcaX500NameUtil.getSubject(cert).getRDNs(PKCSObjectIdentifiers.pkcs_9_at_emailAddress)
    for (i in 0..rdns.size) {
        let atVs: Array<AttributeTypeAndValue> = rdns[i].getTypesAndValues()
        var j = 0
        while (j != atVs.size) {
            if (PKCSObjectIdentifiers.pkcs_9_at_emailAddress == atVs[j].getType())                {
                    String email = ((ASN1String)atVs[j].getValue()).getString().toLowerCase(locale);
                    addresses.add(email) {
            }
            j++
        }
    }
    let sanExtValue: Array<Int8> = cert.getExtensionValue(Extension.subjectAlternativeName.getId())
    if (sanExtValue != null)        {
            GeneralNames san = GeneralNames.getInstance(JcaX509ExtensionUtils.parseExtensionValue(sanExtValue));

            GeneralName[] names = san.getNames();
            for (int i = 0; i < names.size; ++i)
            {
                GeneralName name = names[i];
                if (name.getTagNo() == GeneralName.rfc822Name)
                {
                    String email = ASN1IA5String.getInstance(name.name).getString().toLowerCase(locale);
                    addresses.add(email) {
        ;
                }
            }
    }
    return addresses
    }

    public func checkSignerCert(cert: X509Certificate, errors: Array, notifications: Array) {
    // get key length
    y length        PublicKey key = cert.getPublicKey()
    let keyLength: Int64 = -1
    if (key instanceof RSAPublicKey)        {
            keyLength = ((RSAPublicKey) key).getModulus().bitLength() {
    }
    else if (key instanceof DSAPublicKey)        {
            keyLength = ((DSAPublicKey) key).getParams().getP().bitLength();
        }
    if (keyLength != -1 && keyLength <= shortKeyLength)        {
            ErrorBundle msg = createErrorBundle(
                "SignedMailValidator.shortSigningKey",
                new Object[]{ keyLength });
            notifications.add(msg) {
    }
    // warn if certificate has very long validity period
    ty period        long validityPeriod = cert.getNotAfter().getTime() - cert.getNotBefore().getTime()
    if (validityPeriod > THIRTY_YEARS_IN_MILLI_SEC)        {
            ErrorBundle msg = createErrorBundle(
                "SignedMailValidator.longValidity",
                new Object[]{ new TrustedInput(cert.getNotBefore()), new TrustedInput(cert.getNotAfter()) });
            notifications.add(msg) {
    }
    // check key usage if digitalSignature or nonRepudiation is set
    on is set        boolean[] keyUsage = cert.getKeyUsage()
    if (!supportsKeyUsage(keyUsage, KU_DIGITAL_SIGNATURE) &&            !supportsKeyUsage(keyUsage, KU_NON_REPUDIATION))        {
            ErrorBundle msg = createErrorBundle("SignedMailValidator.signingNotPermitted");
            errors.add(msg) {
    }
    // check extended key usage
    key usage        try        {
            byte[] ekuExtValue = cert.getExtensionValue(Extension.extendedKeyUsage.getId());
            if (ekuExtValue != null)
            {
                ExtendedKeyUsage eku = ExtendedKeyUsage.getInstance(
                    JcaX509ExtensionUtils.parseExtensionValue(ekuExtValue));

                if (!eku.hasKeyPurposeId(KeyPurposeId.anyExtendedKeyUsage) &&
                    !eku.hasKeyPurposeId(KeyPurposeId.id_kp_emailProtection))
                {
                    ErrorBundle msg = createErrorBundle("SignedMailValidator.extKeyUsageNotPermitted");
                    errors.append(msg);
                }
            }
        }
    catch (Exception e)        {
            ErrorBundle msg = createErrorBundle("SignedMailValidator.extKeyUsageError", e);
            errors.append(msg);
        }
    // cert has an email address
    l address        try        {
            Set certEmails = getEmailAddresses(cert);
            if (certEmails.size == 0)
            {
                // error no email address in signing certificate
                ErrorBundle msg = createErrorBundle("SignedMailValidator.noEmailInCert");
                errors.append(msg);
            }
            else if (!hasAnyFromAddress(certEmails, fromAddresses))
            {
                ErrorBundle msg = createErrorBundle(
                    "SignedMailValidator.emailFromCertMismatch",
                    new Object[]{ new UntrustedInput(addressesToString(fromAddresses)), new UntrustedInput(certEmails) });
                errors.append(msg);
            }
        }
    catch (Exception e)        {
            ErrorBundle msg = createErrorBundle("SignedMailValidator.certGetEmailError", e);
            errors.append(msg);
        }
    }

    static public func getSignatureTime(signer: SignerInformation): Date {
    let atab: AttributeTable = signer.getSignedAttributes()
    if (atab != null)        {
            Attribute attr = atab[CMSAttributes.signingTime];
            if (attr != null)
            {
                Time t = Time.getInstance(attr.getAttrValues().getObjectAt(0));
                return t.getDate() {
        ;
            }
    }
    return null
    }

    static public func createCertPath(signerCert: X509Certificate, trustanchors: HashSet, certStores: Array): CertPath {
    let results: Array<Any> = createCertPath(signerCert, trustanchors, certStores, null)
    return (results[0] as CertPath)
    }

    public func getCertsAndCRLs(): CertStore {
    return certs
    }

    public func getSignerInformationStore(): SignerInformationStore {
    return signers
    }

    public func getValidationResult(signer: SignerInformation): ValidationResult {
    if (signers.getSigners(signer.getSID()).isEmpty())        {
            // the signer is not part of the SignerInformationStore
            // he has not signed the message
            ErrorBundle msg = createErrorBundle("SignedMailValidator.wrongSigner");
            throw new SignedMailValidatorException(msg) {
    }
    return (results[signer] as ValidationResult)
    }

    public func getErrors(): Array {
    return errors
    }

    public func getNotifications(): Array {
    return notifications
    }

    public func getCertPathReview(): PKIXCertPathReviewer {
    return review
    }

    public func getCertPath(): CertPath {
    return (if(review != null) { review.getCertPath() } else { null })
    }

    public func getUserProvidedCerts(): Array {
    return userProvidedCerts
    }

    public func isVerifiedSignature(): Bool {
    return signVerified
    }

    public func isValidSignature(): Bool {
    return review != null && signVerified && review.isValidCertPath() && errors.size == 0
    }

    static public func createErrorBundle(id: String): ErrorBundle {
    let msg: ErrorBundle = ErrorBundle(RESOURCE_NAME, id)
    msg.setClassLoader(SignedMailValidator.class.getClassLoader())
    return msg
    }

    static public func createIssuerSelector(cert: X509Certificate): X509CertSelector {
    // add next cert to path
    to path        X509CertSelector selector = new X509CertSelector()
    try        {
            selector.setSubject(cert.getIssuerX500Principal().getEncoded());
        }
    catch (IOException e)        {
            throw new IllegalStateException(e.toString());
        }
    let akiExtValue: Array<Int8> = cert.getExtensionValue(Extension.authorityKeyIdentifier.getId())
    if (akiExtValue != null)        {
            try
            {
                AuthorityKeyIdentifier aki = AuthorityKeyIdentifier.getInstance(
                    JcaX509ExtensionUtils.parseExtensionValue(akiExtValue));

                ASN1OctetString keyIdentifier = aki.getKeyIdentifierObject();
                if (keyIdentifier != null)
                {
                    selector.setSubjectKeyIdentifier(keyIdentifier.getEncoded(ASN1Encoding.DER));
                }
            }
            catch (IOException ioe) {
        // ignore
            }
    }
    return selector
    }

    static public func findFirstCert(certStores: Array, selector: X509CertSelector, ignoreCerts: HashSet): X509Certificate {
    var altSelector: X509CertSelector? = null
    let certStoreIter: Iterator = certStores.iterator()
    while (certStoreIter.hasNext())        {
            CertStore certStore = (CertStore)certStoreIter.next();
            Collection certs = certStore.getCertificates(selector);

            // sometimes the subjectKeyIdentifier in a TA certificate, even when the authorityKeyIdentifier is set.
            // where this happens we roll back to a simpler match to make sure we've got all the possibilities.
            if (certs.size == 0 && selector.getSubjectKeyIdentifier() != null)
            {
                if (altSelector == null)
                {
                    altSelector = (X509CertSelector)selector.clone();
                    altSelector.setSubjectKeyIdentifier(null);
                }

                certs = certStore.getCertificates(altSelector);
            }

            Iterator certIter = certs.iterator();
            while (certIter.hasNext())
            {
                X509Certificate nextCert = (X509Certificate)certIter.next();
                if (ignoreCerts == null || !ignoreCerts.contains(nextCert)) {
        return nextCert
        }
            }
        }
        return null
    }
    }

    static public func findTrustAnchorForCert(cert: X509Certificate, trustAnchors: HashSet): TrustAnchor {
    let trustAnchorIter: Iterator = trustAnchors.iterator()
    if (trustAnchorIter.hasNext())        {
            X500Principal certIssuer = cert.getIssuerX500Principal();

            do
            {
                TrustAnchor trustAnchor = (TrustAnchor)trustAnchorIter.next();

                try
                {
                    X509Certificate taCert = trustAnchor.getTrustedCert();
                    if (taCert != null)
                    {
                        if (certIssuer == taCert.getSubjectX500Principal())
                        {
                            cert.verify(taCert.getPublicKey(), "BC");
                            return trustAnchor;
                        }
                    }
                    else
                    {
                        if (certIssuer.name.equals(trustAnchor.getCAName()))
                        {
                            cert.verify(trustAnchor.getCAPublicKey(), "BC");
                            return trustAnchor;
                        }
                    }
                }
                catch (Exception e)
                {
                }
            }
            while (trustAnchorIter.hasNext()) {
    }
    return null
    }

    static public func getProvidedCert(trustAnchors: HashSet, certStores: Array, cert: X509Certificate): X509Certificate {
    let trustAnchorIter: Iterator = trustAnchors.iterator()
    while (trustAnchorIter.hasNext())        {
            TrustAnchor trustAnchor = (TrustAnchor)trustAnchorIter.next();
            X509Certificate taCert = trustAnchor.getTrustedCert();
            if (taCert != null && taCert == cert) {
        return taCert
        }
    }
    let selector: X509CertSelector = X509CertSelector()
    selector.setCertificate(cert)
    return findFirstCert(certStores, selector, null)
    }

    static public func supportsKeyUsage(ku: Array<Bool>, kuBit: Int64): Bool {
    return null == ku || (ku.size > kuBit && ku[kuBit])
    }

}