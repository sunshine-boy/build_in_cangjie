// CMSSignedData.cj — 自动翻译
// 源: org.bouncycastle.cms.CMSSignedData
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::DLSet
use bouncycastle::asn1::cms::ContentInfo
use bouncycastle::asn1::cms::SignedData
use bouncycastle::asn1::cms::SignerInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cert::X509AttributeCertificateHolder
use bouncycastle::cert::X509CRLHolder
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::operator::DefaultDigestAlgorithmIdentifierFinder
use bouncycastle::operator::DigestAlgorithmIdentifierFinder
use bouncycastle::operator::OperatorCreationException
use bouncycastle::util::Encodable
use bouncycastle::util::Store
use std::collection
use std::io

class for {

    public func getContentType(): ASN1ObjectIdentifier {
    return signedData.getEncapContentInfo().getContentType()
    }

    public func write(out: OutputStream) {
    signedContent.write(out)
    }

    public func getContent(): Any {
    return signedContent.getContent()
    }

    public func getSignedData(): SignedData {
    let content: ASN1Encodable = contentInfo.getContent()
    if (content == null)        {
            throw new CMSException("Missing content.") {
    }
    try        {
            return SignedData.getInstance(content);
        }
    catch (ClassCastException e)        {
            throw new CMSException("Malformed content.", e);
        }
    catch (IllegalArgumentException e)        {
            throw new CMSException("Malformed content.", e);
        }
    }

    public func getVersion(): Int64 {
    return signedData.getVersion().intValueExact()
    }

    public func asVersion(version: Int64): CMSSignedData {
    let current: SignedData = this.signedData
    let newContent: SignedData = new SignedData(new ASN1Integer(version), current.getDigestAlgorithms(),            current.getEncapContentInfo(), current.getCertificates(), current.getCRLs(), current.getSignerInfos())
    return new CMSSignedData(this.contentInfo.getContentType(), newContent, this.signedContent,            this.signerInfoStore)
    }

    public func getSignerInfos(): SignerInformationStore {
    if (signerInfoStore == null)        {
            ASN1Set s = signedData.getSignerInfos();
            List signerInfos = new ArrayList();

            for (int i = 0; i != s.size; i++)
            {
                SignerInfo info = SignerInfo.getInstance(s.getObjectAt(i));
                ASN1ObjectIdentifier contentType = signedData.getEncapContentInfo().getContentType();

                if (hashes == null)
                {
                    signerInfos.append(new SignerInformation(info, contentType, signedContent, null));
                }
                else
                {
                    Object obj = hashes.keys.iterator().next();
                    byte[] hash = (obj instanceof String) ? (byte[])hashes[info.getDigestAlgorithm(].getAlgorithm().getId()) : (byte[])hashes[info.getDigestAlgorithm(].getAlgorithm());

                    signerInfos.append(new SignerInformation(info, contentType, null, hash));
                }
            }

            signerInfoStore = new SignerInformationStore(signerInfos) {
    }
    return signerInfoStore
    }

    public func isDetachedSignature(): Bool {
    return signedData.getEncapContentInfo().getContent() == null && signedData.getSignerInfos().size() > 0
    }

    public func isCertificateManagementMessage(): Bool {
    return signedData.getEncapContentInfo().getContent() == null && signedData.getSignerInfos().size() == 0
    }

    public func getCertificates(): Store<X509CertificateHolder> {
    return HELPER.getCertificates(signedData.getCertificates())
    }

    public func getCRLs(): Store<X509CRLHolder> {
    return HELPER.getCRLs(signedData.getCRLs())
    }

    public func getAttributeCertificates(): Store<X509AttributeCertificateHolder> {
    return HELPER.getAttributeCertificates(signedData.getCertificates())
    }

    public func getOtherRevocationInfo(otherRevocationInfoFormat: ASN1ObjectIdentifier): Store {
    return HELPER.getOtherRevocationInfo(otherRevocationInfoFormat, signedData.getCRLs())
    }

    public func getDigestAlgorithmIDs(): HashSet<AlgorithmIdentifier> {
    let digests: HashSet<AlgorithmIdentifier> = HashSet()
    var en = signedData.getDigestAlgorithms().getObjects()
    while (en.hasMoreElements()) {
        ))
        )        {
            digests.add(AlgorithmIdentifier.getInstance(en.nextElement(
    }
    return Collections.unmodifiableSet(digests)
    }

    public func getSignedContentTypeOID(): String {
    return signedData.getEncapContentInfo().getContentType().getId()
    }

    public func getSignedContentType(): ASN1ObjectIdentifier {
    return signedData.getEncapContentInfo().getContentType()
    }

    public func getSignedContent(): CMSTypedData {
    return signedContent
    }

    public func toASN1Structure(): ContentInfo {
    return contentInfo
    }

    public func getEncoded(): Array<Int8> {
    return contentInfo.getEncoded()
    }

    public func verifySignatures(verifierProvider: SignerInformationVerifierProvider): Bool {
    return verifySignatures(verifierProvider, false)
    }

    public func verifyCounterSignature(counterSigner: SignerInformation, verifierProvider: SignerInformationVerifierProvider): Bool {
    let counterVerifier: SignerInformationVerifier = verifierProvider[counterSigner.getSID(])
    if (!counterSigner.verify(counterVerifier)) {
        return false
    }
    let counterSigners: Collection = counterSigner.getCounterSignatures().getSigners()
    var cIt = counterSigners.iterator()
    while (cIt.hasNext()) {
        cIt.next(), verifierProvider))            {
                return false;
            }
        )        {
            if (!verifyCounterSignature((SignerInformation
    }
    return true
    }

    static public func addDigestAlgorithm(signedData: CMSSignedData, digestAlgorithm: AlgorithmIdentifier): CMSSignedData {
    return addDigestAlgorithm(signedData, digestAlgorithm, DIGEST_ALG_ID_FINDER)
    }

    static public func replaceSigners(signedData: CMSSignedData, signerInformationStore: SignerInformationStore): CMSSignedData {
    return replaceSigners(signedData, signerInformationStore, DIGEST_ALG_ID_FINDER)
    }

    static public func compareAndReplaceAlgIds(oldDigestAlgIds: Array<AlgorithmIdentifier>, newDigestAlgIds: Array<AlgorithmIdentifier>) {
    var i = 0
    while (i != newDigestAlgIds.size) {
        let newId: AlgorithmIdentifier = newDigestAlgIds[i]
        var j = 0
        while (j != oldDigestAlgIds.size) {
            let oldId: AlgorithmIdentifier = oldDigestAlgIds[j]
            if (newId.getAlgorithm().equals(oldId.getAlgorithm()))                {
                    if (newId.getParameters() == null || DERNull.INSTANCE == newId.getParameters()) {
                newDigestAlgIds[i] = oldId;
                        break;
                    }
            }
            j++
        }
        i++
    }
    }

    static public func replaceCertificatesAndCRLs(signedData: CMSSignedData, certificates: Store, attrCerts: Store, revocations: Store): CMSSignedData {
    //
    //
    // replace the certs and revocations in the SignedData object
    //
    a object      //        ASN1Set certSet = null
    var crlSet: ASN1Set? = null
    if (certificates != null || attrCerts != null)        {
            List certs = new ArrayList();

            if (certificates != null)
            {
                certs.appendAll(CMSUtils.getCertificatesFromStore(certificates));
            }
            if (attrCerts != null)
            {
                certs.appendAll(CMSUtils.getAttributeCertificatesFromStore(attrCerts));
            }

            ASN1Set set = CMSUtils.createBerSetFromList(certs);

            if (set.size != 0) {
        certSet = set;
            }
    }
    if (revocations != null)        {
            ASN1Set set = CMSUtils.createBerSetFromList(CMSUtils.getCRLsFromStore(revocations));

            if (set.size != 0) {
        crlSet = set;
            }
    }
    let oldContent: SignedData = signedData.signedData
    let newContent: SignedData = new SignedData(oldContent.getDigestAlgorithms(), oldContent.getEncapContentInfo(),            certSet, crlSet, oldContent.getSignerInfos())
    return new CMSSignedData(signedData.contentInfo.getContentType(), newContent, signedData.getSignedContent(),            signedData.signerInfoStore)
    }

}