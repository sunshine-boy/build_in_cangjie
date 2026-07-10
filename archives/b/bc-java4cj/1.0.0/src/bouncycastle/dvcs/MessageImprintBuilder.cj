// MessageImprintBuilder.cj — 自动翻译
// 源: org.bouncycastle.dvcs.MessageImprintBuilder
// 模块: bouncycastle::dvcs

use bouncycastle::asn1::x509::DigestInfo
use bouncycastle::operator::DigestCalculator
use std::io

class MessageImprintBuilder {

    public func build(message: Array<Int8>): MessageImprint {
    try        {
            OutputStream dOut = digestCalculator.getOutputStream();

            dOut.write(message);

            dOut.close();

            return new MessageImprint(new DigestInfo(digestCalculator.getAlgorithmIdentifier(), digestCalculator.getDigest()));
        }
    catch (Exception e)        {
            throw new DVCSException("unable to build MessageImprint: " + e.getMessage(), e);
        }
    }

}