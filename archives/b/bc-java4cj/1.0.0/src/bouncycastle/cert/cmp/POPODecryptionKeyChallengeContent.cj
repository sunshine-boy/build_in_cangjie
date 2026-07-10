// POPODecryptionKeyChallengeContent.cj — 自动翻译
// 源: org.bouncycastle.cert.cmp.POPODecryptionKeyChallengeContent
// 模块: bouncycastle::cert::cmp

use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::cmp::Challenge
use bouncycastle::asn1::cmp::PKIBody
use bouncycastle::asn1::cmp::POPODecKeyChallContent
use bouncycastle::operator::DigestCalculator
use bouncycastle::operator::DigestCalculatorProvider
use bouncycastle::operator::OperatorCreationException

class POPODecryptionKeyChallengeContent {

    public func toChallengeArray(): Array<ChallengeContent> {
    let result: Array<ChallengeContent> = Array<ChallengeContent>(content.size)
    var owfCalc: DigestCalculator? = null
    var i = 0
    while (i != result.size) {
        let c: Challenge = Challenge.getInstance(content.getObjectAt(i))
        if (c.getOwf() != null)            {
                try
                {
                    owfCalc = owfCalcProvider[c.getOwf(]);
                }
                catch (OperatorCreationException e)
                {
                    throw new CMPException(e.getMessage(), e) {
            ;
                }
        }
        result[i] = new ChallengeContent(Challenge.getInstance(content.getObjectAt(i)), owfCalc)
        i++
    }
    return result
    }

    static public func fromPKIBody(pkiBody: PKIBody, owfProvider: DigestCalculatorProvider): POPODecryptionKeyChallengeContent {
    if (pkiBody.getType() != PKIBody.TYPE_POPO_CHALL)        {
            throw new IllegalArgumentException("content of PKIBody wrong type: " + pkiBody.getType()) {
    }
    return new POPODecryptionKeyChallengeContent(POPODecKeyChallContent.getInstance(pkiBody.getContent()), owfProvider)
    }

    public func toASN1Structure(): POPODecKeyChallContent {
    return POPODecKeyChallContent.getInstance(content)
    }

}