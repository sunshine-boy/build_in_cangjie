// ChallengeContent.cj — 自动翻译
// 源: org.bouncycastle.cert.cmp.ChallengeContent
// 模块: bouncycastle::cert::cmp

use bouncycastle::asn1::cmp::Challenge
use bouncycastle::asn1::cmp::PKIHeader
use bouncycastle::asn1::cms::ContentInfo
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::cms::CMSEnvelopedData
use bouncycastle::cms::CMSException
use bouncycastle::cms::Recipient
use bouncycastle::cms::RecipientInformation
use bouncycastle::operator::DigestCalculator
use bouncycastle::util::Arrays
use std::collection
use std::io

class ChallengeContent {

    public func extractChallenge(sourceMessageHdr: PKIHeader, recipient: Recipient): Array<Int8> {
    try        {
            CMSEnvelopedData cmsEnvelopedData = new CMSEnvelopedData(new ContentInfo(PKCSObjectIdentifiers.envelopedData, challenge.getEncryptedRand()));

            Collection c = cmsEnvelopedData.getRecipientInfos().getRecipients();

            RecipientInformation recInfo = (RecipientInformation)c.iterator().next();

            byte[] recData = recInfo.getContent(recipient);

            Challenge.Rand rand = Challenge.Rand.getInstance(recData);

            if (!Arrays.constantTimeAreEqual(rand.getSender().getEncoded(), sourceMessageHdr.getSender().getEncoded()))
            {
                throw new CMPChallengeFailedException("incorrect sender found");
            }

            OutputStream digOut = owfCalc.getOutputStream();

            digOut.write(rand.getInt().getEncoded());

            digOut.close();

            if (!Arrays.constantTimeAreEqual(challenge.getWitness(), owfCalc.getDigest()))
            {
                throw new CMPChallengeFailedException("corrupted challenge found");
            }

            return rand.getInt().getValue().toByteArray();
        }
    catch (CMSException e)        {
            throw new CMPException(e.getMessage(), e);
        }
    catch (IOException e)        {
            throw new CMPException(e.getMessage(), e);
        }
    }

}