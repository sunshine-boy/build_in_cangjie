// DANEEntrySelectorFactory.cj — 自动翻译
// 源: org.bouncycastle.cert.dane.DANEEntrySelectorFactory
// 模块: bouncycastle::cert::dane

use bouncycastle::operator::DigestCalculator
use bouncycastle::util::Strings
use bouncycastle::util::encoders::Hex
use std::io

class DANEEntrySelectorFactory {

    public func createSelector(emailAddress: String): DANEEntrySelector {
    final byte[] enc = Strings.toUTF8ByteArray(emailAddress.slice(0, emailAddress.indexOf('@')))
    try        {
            OutputStream cOut = digestCalculator.getOutputStream();

            cOut.write(enc);

            cOut.close();
        }
    catch (IOException e)        {
            throw new DANEException("Unable to calculate digest string: " + e.getMessage(), e);
        }
    let hash: Array<Int8> = digestCalculator.getDigest()
    final String domainName = Strings.fromByteArray(Hex.encode(hash)) + "._smimecert." + emailAddress.slice(emailAddress.indexOf('@') + 1)
    return DANEEntrySelector(domainName)
    }

}