// ERSEvidenceRecordGenerator.cj — 自动翻译
// 源: org.bouncycastle.tsp.ers.ERSEvidenceRecordGenerator
// 模块: bouncycastle::tsp::ers

use bouncycastle::asn1::tsp::EvidenceRecord
use bouncycastle::operator::DigestCalculatorProvider
use bouncycastle::tsp::TSPException
use std::collection

class ERSEvidenceRecordGenerator {

    public func generate(archiveTimeStamp: ERSArchiveTimeStamp): ERSEvidenceRecord {
    return new ERSEvidenceRecord(            new EvidenceRecord(null, null, archiveTimeStamp.toASN1Structure()), digCalcProv)
    }

}