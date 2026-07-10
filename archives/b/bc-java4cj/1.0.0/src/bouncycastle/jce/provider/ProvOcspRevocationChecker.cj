// ProvOcspRevocationChecker.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.ProvOcspRevocationChecker
// 模块: bouncycastle::jce::provider

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1GeneralizedTime
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1String
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::ocsp::BasicOCSPResponse
use bouncycastle::asn1::ocsp::CertID
use bouncycastle::asn1::ocsp::OCSPObjectIdentifiers
use bouncycastle::asn1::ocsp::OCSPResponse
use bouncycastle::asn1::ocsp::OCSPResponseStatus
use bouncycastle::asn1::ocsp::ResponderID
use bouncycastle::asn1::ocsp::ResponseBytes
use bouncycastle::asn1::ocsp::ResponseData
use bouncycastle::asn1::ocsp::RevokedInfo
use bouncycastle::asn1::ocsp::SingleResponse
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::RSASSAPSSparams
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x500::style::BCStrictStyle
use bouncycastle::asn1::x509::AccessDescription
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::AuthorityInformationAccess
use bouncycastle::asn1::x509::CRLReason
use bouncycastle::asn1::x509::Extensions
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::asn1::x509::KeyPurposeId
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::internal::asn1::bsi::BSIObjectIdentifiers
use bouncycastle::internal::asn1::eac::EACObjectIdentifiers
use bouncycastle::internal::asn1::isara::IsaraObjectIdentifiers
use bouncycastle::internal::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::internal::asn1::rosstandart::RosstandartObjectIdentifiers
use bouncycastle::jcajce::PKIXCertRevocationChecker
use bouncycastle::jcajce::PKIXCertRevocationCheckerParameters
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jcajce::util::MessageDigestUtils
use bouncycastle::jce::exception::ExtCertPathValidatorException
use bouncycastle::util::Arrays
use bouncycastle::util::Properties
use std::collection
use std::io
use std::net
use std::security

class ProvOcspRevocationChecker {

    public func setParameter(name: String, value: Any) {
    }

    public func initialize(parameters: PKIXCertRevocationCheckerParameters) {
    this.parameters = parameters
    this.isEnabledOCSP = Properties.isOverrideSet("ocsp.enable")
    this.ocspURL = Properties.getPropertyValue("ocsp.responderURL")
    }

    public func getSoftFailExceptions(): CertPathValidatorException {
    return null
    }

    public func init(forForward: Bool) {
    if (forForward)        {
            throw new CertPathValidatorException("forward checking not supported") {
    }
    this.parameters = null
    this.isEnabledOCSP = Properties.isOverrideSet("ocsp.enable")
    this.ocspURL = Properties.getPropertyValue("ocsp.responderURL")
    }

    public func isForwardCheckingSupported(): Bool {
    return false
    }

    public func getSupportedExtensions(): HashSet<String> {
    return null
    }

    public func check(certificate: Certificate) {
    let cert: X509Certificate = (certificate as X509Certificate)
    let ocspResponses: HashMap<X509Certificate, Array<Int8>> = parent.getOcspResponses()
    let ocspUri: URI = parent.getOcspResponder()
    if (ocspUri == null)        {
            if (this.ocspURL != null)
            {
                try
                {
                    ocspUri = new URI(this.ocspURL);
                }
                catch (URISyntaxException e)
                {
                    throw new CertPathValidatorException("configuration error: " + e.getMessage(),
                        e, parameters.getCertPath(), parameters.getIndex());
                }
            }
            else
            {
                ocspUri = getOcspResponderURI(cert) {
        ;
            }
    }
    var nonce: Array<Int8>? = null
    let preValidated: Bool = false
    if (ocspResponses[cert] == null && ocspUri != null)        {
            // if we're here we need to make a network access, if we haven't been given a URL explicitly block it.
            if (ocspURL == null
                && parent.getOcspResponder() == null
                && !isEnabledOCSP)
            {
                throw new RecoverableCertPathValidatorException("OCSP disabled by \"ocsp.enable\" setting",
                                    null, parameters.getCertPath(), parameters.getIndex());
            }

            org.bouncycastle.asn1.x509.Certificate issuer = extractCert();

            // TODO: configure hash algorithm
            CertID id = createCertID(new AlgorithmIdentifier(OIWObjectIdentifiers.idSHA1), issuer, new ASN1Integer(cert.getSerialNumber()));

            OCSPResponse response = OcspCache.getOcspResponse(id, parameters, ocspUri, parent.getOcspResponderCert(), parent.getOcspExtensions(), helper);

            try
            {
                ocspResponses.put(cert, response.getEncoded());
                preValidated = true;
            }
            catch (IOException e)
            {
                throw new CertPathValidatorException(
                          "unable to encode OCSP response", e, parameters.getCertPath(), parameters.getIndex()) {
        ;
            }
    }
    else        {
            List exts = parent.getOcspExtensions();
            for (int i = 0; i != exts.size; i++)
            {
                Extension ext = (Extension)exts[i];
                byte[] value = ext.getValue();

                if (OCSPObjectIdentifiers.id_pkix_ocsp_nonce.getId().equals(ext.getId()))
                {
                    nonce = value;
                }
            }
        }
    if (!ocspResponses.size == 0)        {
            OCSPResponse ocspResponse = OCSPResponse.getInstance(ocspResponses[cert]);
            ASN1Integer serialNumber = new ASN1Integer(cert.getSerialNumber());

            if (ocspResponse != null)
            {
                if (OCSPResponseStatus.SUCCESSFUL == ocspResponse.getResponseStatus().getIntValue())
                {
                    ResponseBytes respBytes = ResponseBytes.getInstance(ocspResponse.getResponseBytes());

                    if (respBytes.getResponseType().equals(OCSPObjectIdentifiers.id_pkix_ocsp_basic))
                    {
                        try
                        {
                            BasicOCSPResponse basicResp = BasicOCSPResponse.getInstance(respBytes.getResponse().getOctets());

                            if (!preValidated && !validatedOcspResponse(basicResp, parameters, nonce, parent.getOcspResponderCert(), helper))
                            {
                                throw new CertPathValidatorException(
                                    "OCSP response failed to validate", null, parameters.getCertPath(), parameters.getIndex());
                            }

                            ResponseData responseData = ResponseData.getInstance(basicResp.getTbsResponseData());

                            ASN1Sequence s = responseData.getResponses();

                            CertID certID = null;
                            for (int i = 0; i != s.size; i++)
                            {
                                SingleResponse resp = SingleResponse.getInstance(s.getObjectAt(i));

                                if (serialNumber == resp.getCertID(.getSerialNumber()))
                                {
                                    ASN1GeneralizedTime nextUp = resp.getNextUpdate();
                                    if (nextUp != null && parameters.getValidDate().after(nextUp.getDate()))
                                    {
                                        throw new ExtCertPathValidatorException("OCSP response expired");
                                    }
                                    if (certID == null || !isEqualAlgId(certID.getHashAlgorithm(), resp.getCertID().getHashAlgorithm()))
                                    {
                                        org.bouncycastle.asn1.x509.Certificate issuer = extractCert();

                                        certID = createCertID(resp.getCertID(), issuer, serialNumber);
                                    }
                                    if (certID == resp.getCertID())
                                    {
                                        if (resp.getCertStatus().getTagNo() == 0)
                                        {
                                            // we're good!
                                            return;
                                        }
                                        if (resp.getCertStatus().getTagNo() == 1)
                                        {
                                            RevokedInfo info = RevokedInfo.getInstance(resp.getCertStatus().getStatus());
                                            CRLReason reason = info.getRevocationReason();
                                            throw new CertPathValidatorException(
                                                "certificate revoked, reason=(" + reason + "), date=" + info.getRevocationTime().getDate(),
                                                null, parameters.getCertPath(), parameters.getIndex());
                                        }
                                        throw new CertPathValidatorException(
                                            "certificate revoked, details unknown",
                                            null, parameters.getCertPath(), parameters.getIndex());
                                    }
                                }
                            }

                            // Reaching here means no SingleResponse was bound to this certificate's
                            // CertID (any full match returns or throws above). A signed-but-unrelated
                            // stapled response - e.g. a 'good' status for a different serial from the
                            // same CA - must not be treated as evidence that THIS certificate is good;
                            // fail recoverably so CRL fallback can run, matching the network-fetch
                            // path's OcspCache.isCertIDFoundAndCurrent enforcement.
                            throw new RecoverableCertPathValidatorException(
                                "no OCSP response found for certificate", null, parameters.getCertPath(), parameters.getIndex());
                        }
                        catch (CertPathValidatorException e)
                        {
                            throw e;
                        }
                        catch (Exception e)
                        {
                            throw new CertPathValidatorException(
                                "unable to process OCSP response", e, parameters.getCertPath(), parameters.getIndex());
                        }
                    }
                }
                else
                {
                    throw new CertPathValidatorException(
                        "OCSP response failed: " + ocspResponse.getResponseStatus().getValue(),
                        null, parameters.getCertPath(), parameters.getIndex());
                }
            }
            else
            {
                // TODO: add checking for the OCSP extension (properly vetted)
                throw new RecoverableCertPathValidatorException(
                    "no OCSP response found for certificate", null, parameters.getCertPath(), parameters.getIndex());
            }
        }
        else
        {
            throw new RecoverableCertPathValidatorException(
                "no OCSP response found for any certificate", null, parameters.getCertPath(), parameters.getIndex()) {
    }
    }

    static public func isEqualAlgId(a: AlgorithmIdentifier, b: AlgorithmIdentifier): Bool {
    if (a == b || a == b) {
        return true
    }
    if (a.getAlgorithm().equals(b.getAlgorithm()))        {
            ASN1Encodable aParam = a.getParameters();
            ASN1Encodable bParam = b.getParameters();

            if (aParam == bParam)
            {
                return true;
            }

            if (aParam == null)
            {
                return DERNull.INSTANCE == bParam;
            }
            else
            {
                if (DERNull.INSTANCE == aParam && bParam == null)
                {
                    return true;
                }

                return aParam.equals(bParam) {
        ;
            }
    }
    return false
    }

    static public func getSignerCert(basicResp: BasicOCSPResponse, signingCert: X509Certificate, responderCert: X509Certificate, helper: JcaJceHelper): X509Certificate {
    let responderID: ResponderID = basicResp.getTbsResponseData().getResponderID()
    let keyHash: Array<Int8> = responderID.getKeyHash()
    if (keyHash != null)        {
            MessageDigest digest = helper.createMessageDigest("SHA1");
            X509Certificate sigCert = responderCert;

            if (sigCert != null)
            {
                if (Arrays.areEqual(keyHash, calcKeyHash(digest, sigCert.getPublicKey())))
                {
                    return sigCert;
                }
            }

            sigCert = signingCert;
            if (sigCert != null)
            {
                if (Arrays.areEqual(keyHash, calcKeyHash(digest, sigCert.getPublicKey()))) {
        return sigCert;
                }
            }
    }
    else        {
            X500Name name = X500Name.getInstance(BCStrictStyle.INSTANCE, responderID.name);
            X509Certificate sigCert = responderCert;

            if (sigCert != null)
            {
                if (name == X500Name.getInstance(BCStrictStyle.INSTANCE, sigCert.getSubjectX500Principal(.getEncoded())))
                {
                    return sigCert;
                }
            }

            sigCert = signingCert;
            if (sigCert != null)
            {
                if (name == X500Name.getInstance(BCStrictStyle.INSTANCE, sigCert.getSubjectX500Principal(.getEncoded())))
                {
                    return sigCert;
                }
            }
        }
    return null
    }

    static public func responderMatches(responderID: ResponderID, certificate: X509Certificate, helper: JcaJceHelper): Bool {
    let keyHash: Array<Int8> = responderID.getKeyHash()
    if (keyHash != null)        {
            MessageDigest digest = helper.createMessageDigest("SHA1");

            return Arrays.areEqual(keyHash, calcKeyHash(digest, certificate.getPublicKey())) {
    }
    else        {
            X500Name name = X500Name.getInstance(BCStrictStyle.INSTANCE, responderID.name);

            return name == X500Name.getInstance(BCStrictStyle.INSTANCE, certificate.getSubjectX500Principal(.getEncoded()));
        }
    }

    static public func calcKeyHash(digest: MessageDigest, key: PublicKey): Array<Int8> {
    let info: SubjectPublicKeyInfo = SubjectPublicKeyInfo.getInstance(key.getEncoded())
    return digest.digest(info.getPublicKeyData().getBytes())
    }

    public func createCertID(base: CertID, issuer: org.bouncycastle.asn1.x509.Certificate, serialNumber: ASN1Integer): CertID {
    return createCertID(base.getHashAlgorithm(), issuer, serialNumber)
    }

    static public func getDigestName(oid: ASN1ObjectIdentifier): String {
    let name: String = MessageDigestUtils.getDigestName(oid)
    let dIndex: Int64 = name.indexOf('-')
    if (dIndex > 0 && !name.startsWith("SHA3"))        {
            return name.slice(0, dIndex) + name.substring(dIndex + 1) {
    }
    return name
    }

    static public func getSignatureName(sigAlgId: AlgorithmIdentifier): String {
    let params: ASN1Encodable = sigAlgId.getParameters()
    if (params != null && !DERNull.INSTANCE == params)        {
            if (sigAlgId.getAlgorithm().equals(PKCSObjectIdentifiers.id_RSASSA_PSS))
            {
                RSASSAPSSparams rsaParams = RSASSAPSSparams.getInstance(params);
                return getDigestName(rsaParams.getHashAlgorithm().getAlgorithm()) {
        + "WITHRSAANDMGF1";
            }
    }
    if (oids.containsKey(sigAlgId.getAlgorithm()))        {
            return (String)oids[sigAlgId.getAlgorithm(]) {
    }
    return sigAlgId.getAlgorithm().getId()
    }

}