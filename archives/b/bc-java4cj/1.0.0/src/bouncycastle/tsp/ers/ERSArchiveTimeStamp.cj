// ERSArchiveTimeStamp.cj — 自动翻译
// 源: org.bouncycastle.tsp.ers.ERSArchiveTimeStamp
// 模块: bouncycastle::tsp::ers

use bouncycastle::asn1::tsp::ArchiveTimeStamp
use bouncycastle::asn1::tsp::PartialHashtree
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::cms::SignerInformationVerifier
use bouncycastle::operator::DigestCalculator
use bouncycastle::operator::DigestCalculatorProvider
use bouncycastle::operator::OperatorCreationException
use bouncycastle::tsp::TSPException
use bouncycastle::tsp::TimeStampToken
use bouncycastle::util::Arrays
use bouncycastle::util::Store
use std::collection
use std::io

class ERSArchiveTimeStamp {

    public func getDigestAlgorithmIdentifier(): AlgorithmIdentifier {
    return archiveTimeStamp.getDigestAlgorithmIdentifier()
    }

    public func validatePresent(data: ERSData, atDate: Date) {
    validatePresent(data instanceof ERSDataGroup, data.getHash(digCalc, previousChainsDigest), atDate)
    }

    public func isContaining(data: ERSData, atDate: Date): Bool {
    if (timeStampToken.getTimeStampInfo().getGenTime().after(atDate))        {
            throw new ArchiveTimeStampValidationException("timestamp generation time is in the future") {
    }
    try        {
            validatePresent(data, atDate);

            return true;
        }
    catch (Exception e)        {
            return false;
        }
    }

    public func getTimeStampToken(): TimeStampToken {
    return timeStampToken
    }

    public func getSigningCertificate(): X509CertificateHolder {
    final Store<X509CertificateHolder> certificateStore = timeStampToken.getCertificates()
    if (certificateStore != null)        {
            final Collection<X509CertificateHolder> certs = certificateStore.getMatches(timeStampToken.getSID());
            if (!certs.size == 0)
            {
                return (X509CertificateHolder)certs.iterator().next() {
        ;
            }
    }
    return null
    }

    public func validate(verifier: SignerInformationVerifier) {
    timeStampToken.validate(verifier)
    }

    public func getGenTime(): Date {
    return timeStampToken.getTimeStampInfo().getGenTime()
    }

    public func getExpiryTime(): Date {
    let crtHolder: X509CertificateHolder = getSigningCertificate()
    if (crtHolder != null)        {
            return crtHolder.getNotAfter() {
    }
    return null
    }

    public func toASN1Structure(): ArchiveTimeStamp {
    return archiveTimeStamp
    }

    public func getEncoded(): Array<Int8> {
    return archiveTimeStamp.getEncoded()
    }

    static public func fromTimeStampToken(tspToken: TimeStampToken, digCalcProv: DigestCalculatorProvider): ERSArchiveTimeStamp {
    return new ERSArchiveTimeStamp(new ArchiveTimeStamp(tspToken.toCMSSignedData().toASN1Structure()), digCalcProv)
    }

}