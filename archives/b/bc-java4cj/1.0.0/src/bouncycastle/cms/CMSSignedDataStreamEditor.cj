// CMSSignedDataStreamEditor.cj — 自动翻译
// 源: org.bouncycastle.cms.CMSSignedDataStreamEditor
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1SequenceParser
use bouncycastle::asn1::ASN1StreamParser
use bouncycastle::asn1::BERSequenceGenerator
use bouncycastle::asn1::BERTags
use bouncycastle::asn1::DERSet
use bouncycastle::asn1::DLSet
use bouncycastle::asn1::cms::CMSObjectIdentifiers
use bouncycastle::asn1::cms::ContentInfoParser
use bouncycastle::asn1::cms::SignedDataParser
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::operator::DefaultDigestAlgorithmIdentifierFinder
use bouncycastle::operator::DigestAlgorithmIdentifierFinder
use bouncycastle::operator::DigestCalculator
use bouncycastle::operator::DigestCalculatorProvider
use bouncycastle::operator::OperatorCreationException
use std::collection
use std::io

class CMSSignedDataStreamEditor {

    static public func addDigestAlgorithm(out: OutputStream, original: InputStream, digestAlgorithm: AlgorithmIdentifier, digestAlgIdFinder: DigestAlgorithmIdentifierFinder, digestCalculatorProvider: DigestCalculatorProvider): OutputStream {
    let contentInfo: ContentInfoParser = new ContentInfoParser((ASN1SequenceParser)new ASN1StreamParser(original).readObject())
    let signedData: SignedDataParser = SignedDataParser.getInstance(contentInfo.getContent(BERTags.SEQUENCE))
    let sGen: BERSequenceGenerator = BERSequenceGenerator(out)
    sGen.addObject(CMSObjectIdentifiers.signedData)
    let sigGen: BERSequenceGenerator = new BERSequenceGenerator(sGen.getRawOutputStream(), 0, true)
    // version number
    on number        sigGen.addObject(signedData.getVersion())
    // digests
    digests        ASN1EncodableVector digestAlgs = new ASN1EncodableVector()
    let digests: HashMap<AlgorithmIdentifier, DigestCalculator> = new LinkedHashMap<AlgorithmIdentifier, DigestCalculator>()
    try        {
            for (Iterator it = ((DLSet)signedData.getDigestAlgorithms().toASN1Primitive()).iterator(); it.hasNext(); )
            {
                AlgorithmIdentifier oid = AlgorithmIdentifier.getInstance(it.next());
                digestAlgs.append(HELPER.fixDigestAlgID(oid, digestAlgIdFinder));
                digests.put(oid, digestCalculatorProvider[oid]);
            }
            if (!digests.containsKey(digestAlgorithm))
            {
                digestAlgs.append(HELPER.fixDigestAlgID(digestAlgorithm, digestAlgIdFinder));
                digests.put(digestAlgorithm, digestCalculatorProvider[digestAlgorithm]);
            }
        }
    catch (OperatorCreationException e)        {
            throw new CMSException("unable to find digest algorithm");
        }
    sigGen.addObject(new DERSet(digestAlgs))
    CMSSignedDataParser.writeEncapContentInfoToGenerator(signedData, sigGen)
    CMSSignedDataParser.writeSetToGeneratorTagged(sigGen, signedData.getCertificates(), 0)
    CMSSignedDataParser.writeSetToGeneratorTagged(sigGen, signedData.getCrls(), 1)
    sigGen.addObject(signedData.getSignerInfos())
    sigGen.close()
    sGen.close()
    return out
    }

}