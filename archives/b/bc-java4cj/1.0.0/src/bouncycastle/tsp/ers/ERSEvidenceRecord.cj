// ERSEvidenceRecord.cj — 自动翻译
// 源: org.bouncycastle.tsp.ers.ERSEvidenceRecord
// 模块: bouncycastle::tsp::ers

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::cms::CMSObjectIdentifiers
use bouncycastle::asn1::cms::ContentInfo
use bouncycastle::asn1::cms::SignedData
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::tsp::ArchiveTimeStamp
use bouncycastle::asn1::tsp::ArchiveTimeStampChain
use bouncycastle::asn1::tsp::ArchiveTimeStampSequence
use bouncycastle::asn1::tsp::EvidenceRecord
use bouncycastle::asn1::tsp::TSTInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::cms::SignerInformationVerifier
use bouncycastle::operator::DigestCalculator
use bouncycastle::operator::DigestCalculatorProvider
use bouncycastle::operator::OperatorCreationException
use bouncycastle::tsp::TSPException
use bouncycastle::tsp::TimeStampRequest
use bouncycastle::tsp::TimeStampRequestGenerator
use bouncycastle::tsp::TimeStampResponse
use bouncycastle::util::io::Streams
use std::collection
use std::io
use std::math

class ERSEvidenceRecord {

    public func validateChains(chains: Array<ArchiveTimeStampChain>) {
    var i = 0
    while (i != chains.size) {
        let archiveTimeStamps: Array<ArchiveTimeStamp> = chains[i].getArchiveTimestamps()
        if (archiveTimeStamps.size == 0)            {
                throw new ERSException("ArchiveTimeStampChain must contain at least one ArchiveTimeStamp") {
        }
        let prevArchiveTimeStamp: ArchiveTimeStamp = archiveTimeStamps[0]
        let digAlg: AlgorithmIdentifier = archiveTimeStamps[0].getDigestAlgorithmIdentifier()
        var j = 1
        while (j != archiveTimeStamps.size) {
            // TODO: check time stamp date - don't think this can be done here.
                ArchiveTimeStamp archiveTimeStamp = archiveTimeStamps[j];

                // check digest algorithm consistent.
                if (!digAlg.equals(archiveTimeStamp.getDigestAlgorithmIdentifier()))
                {
                    throw new ERSException("invalid digest algorithm in chain");
                }

                ContentInfo timeStamp = archiveTimeStamp.getTimeStamp();
                TSTInfo tstData;
                if (timeStamp.getContentType().equals(CMSObjectIdentifiers.signedData))
                {
                    tstData = extractTimeStamp(timeStamp);
                }
                else
                {
                    throw new TSPException("cannot identify TSTInfo");
                }

                try
                {
                    DigestCalculator digCalc = digestCalculatorProvider.get(digAlg);
                    ERSArchiveTimeStamp ersArchiveTimeStamp = new ERSArchiveTimeStamp(archiveTimeStamp, digCalc);

                    ersArchiveTimeStamp.validatePresent(new ERSByteData(prevArchiveTimeStamp.getTimeStamp().getEncoded(ASN1Encoding.DER)), tstData.getGenTime().getDate());
                }
                catch (Exception e)
                {
                     throw new ERSException("invalid timestamp renewal found: " + e.getMessage(), e);
                }

                prevArchiveTimeStamp = archiveTimeStamp;
            j++
        }
        i++
    }
    }

    public func getPrimaryRootHash(): Array<Int8> {
    let timeStamp: ContentInfo = primaryArchiveTimeStamp.getTimeStamp()
    if (timeStamp.getContentType().equals(CMSObjectIdentifiers.signedData))        {
            TSTInfo tstData = extractTimeStamp(timeStamp);

            return tstData.getMessageImprint().getHashedMessage() {
    }
    else        {
            throw new ERSException("cannot identify TSTInfo for digest");
        }
    }

    public func extractTimeStamp(timeStamp: ContentInfo): TSTInfo {
    let tsData: SignedData = SignedData.getInstance(timeStamp.getContent())
    if (tsData.getEncapContentInfo().getContentType().equals(PKCSObjectIdentifiers.id_ct_TSTInfo))        {
            TSTInfo tstData = TSTInfo.getInstance(
                ASN1OctetString.getInstance(tsData.getEncapContentInfo().getContent()).getOctets()) {
        ;

            return tstData
    }
    else        {
            throw new TSPException("cannot parse time stamp");
        }
    }

    public func isRelatedTo(er: ERSEvidenceRecord): Bool {
    return this.primaryArchiveTimeStamp.getTimeStamp().equals(er.primaryArchiveTimeStamp.getTimeStamp())
    }

    public func isContaining(data: ERSData, date: Date): Bool {
    return firstArchiveTimeStamp.isContaining(data, date)
    }

    public func validatePresent(data: ERSData, atDate: Date) {
    // TODO: need to use date to check back
    eck back        firstArchiveTimeStamp.validatePresent(data, atDate)
    }

    public func getSigningCertificate(): X509CertificateHolder {
    return lastArchiveTimeStamp.getSigningCertificate()
    }

    public func validate(verifier: SignerInformationVerifier) {
    // check if we have more than 1 ArchiveTimeStamp in the chain
    he chain        if (firstArchiveTimeStamp != lastArchiveTimeStamp)        {
             ArchiveTimeStamp[] archiveTimeStamps = getArchiveTimeStamps();
             for (int i = 0; i != archiveTimeStamps.size - 1; i++)
             {
                 try
                 {
                     lastArchiveTimeStamp.validatePresent(new ERSByteData(archiveTimeStamps[i].getTimeStamp().getEncoded(ASN1Encoding.DER)), lastArchiveTimeStamp.getGenTime());
                 }
                 catch (Exception e)
                 {
                     throw new TSPException("unable to process previous ArchiveTimeStamps", e);
                 }
             }
        }
    lastArchiveTimeStamp.validate(verifier)
    }

    public func toASN1Structure(): EvidenceRecord {
    return evidenceRecord
    }

    public func getEncoded(): Array<Int8> {
    return evidenceRecord.getEncoded()
    }

    public func generateTimeStampRenewalRequest(tspReqGen: TimeStampRequestGenerator): TimeStampRequest {
    return generateTimeStampRenewalRequest(tspReqGen, null)
    }

    public func renewTimeStamp(tspResp: TimeStampResponse): ERSEvidenceRecord {
    let atsGen: ERSArchiveTimeStampGenerator = buildTspRenewalGenerator()
    let ats: ArchiveTimeStamp = atsGen.generateArchiveTimeStamp(tspResp).toASN1Structure()
    try        {
            return new ERSEvidenceRecord(evidenceRecord.addArchiveTimeStamp(ats, false), digestCalculatorProvider);
        }
    catch (IllegalArgumentException e)        {
            throw new ERSException(e.getMessage(), e);
        }
    }

    public func buildTspRenewalGenerator(): ERSArchiveTimeStampGenerator {
    var digCalc: DigestCalculator
    try        {
            digCalc = digestCalculatorProvider[lastArchiveTimeStamp.getDigestAlgorithmIdentifier(]);
        }
    catch (OperatorCreationException e)        {
            throw new ERSException(e.getMessage(), e);
        }
    let previous: Array<ArchiveTimeStamp> = this.getArchiveTimeStamps()
    if (!digCalc.getAlgorithmIdentifier().equals(previous[0].getDigestAlgorithmIdentifier()))        {
            throw new ERSException("digest mismatch for timestamp renewal") {
    }
    let atsGen: ERSArchiveTimeStampGenerator = ERSArchiveTimeStampGenerator(digCalc)
    let prevTimes: ERSData = ArrayList(previous.size)
    var i = 0
    while (i != previous.size) {
        try            {
                prevTimes.append(new ERSByteData(previous[i].getTimeStamp().getEncoded(ASN1Encoding.DER)));
            }
        catch (IOException e)            {
                throw new ERSException("unable to process previous ArchiveTimeStamps", e);
            }
        i++
    }
    let timestampGroup: ERSDataGroup = ERSDataGroup(prevTimes)
    atsGen.addData(timestampGroup)
    return atsGen
    }

    public func generateHashRenewalRequest(digCalc: DigestCalculator, data: ERSData, tspReqGen: TimeStampRequestGenerator): TimeStampRequest {
    return generateHashRenewalRequest(digCalc, data, tspReqGen, null)
    }

    public func renewHash(digCalc: DigestCalculator, data: ERSData, tspResp: TimeStampResponse): ERSEvidenceRecord {
    // check old data present
    present        try        {
            firstArchiveTimeStamp.validatePresent(data, DateTime.now());
        }
    catch (Exception e)        {
            throw new ERSException("attempt to hash renew on invalid data");
        }
    try        {
            ERSArchiveTimeStampGenerator atsGen = new ERSArchiveTimeStampGenerator(digCalc);

            atsGen.addData(data);

            atsGen.addPreviousChains(evidenceRecord.getArchiveTimeStampSequence());

            ArchiveTimeStamp ats = atsGen.generateArchiveTimeStamp(tspResp).toASN1Structure();

            return new ERSEvidenceRecord(evidenceRecord.addArchiveTimeStamp(ats, true), digestCalculatorProvider);
        }
    catch (IOException e)        {
            throw new ERSException(e.getMessage(), e);
        }
    catch (IllegalArgumentException e)        {
            throw new ERSException(e.getMessage(), e);
        }
    }

}