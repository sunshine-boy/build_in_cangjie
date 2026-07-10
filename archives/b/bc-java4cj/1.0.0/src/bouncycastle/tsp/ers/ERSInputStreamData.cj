// ERSInputStreamData.cj — 自动翻译
// 源: org.bouncycastle.tsp.ers.ERSInputStreamData
// 模块: bouncycastle::tsp::ers

use bouncycastle::operator::DigestCalculator
use bouncycastle::util::io::Streams
use std::io

class for {

    public func calculateHash(digestCalculator: DigestCalculator, previousChainHash: Array<Int8>): Array<Int8> {
    var hash: Array<Int8>
    if (contentBytes != null)        {
            hash = ERSUtil.calculateDigest(digestCalculator, contentBytes) {
    }
    else        {
            try
            {
                InputStream content = new FileInputStream(contentFile);
                hash = ERSUtil.calculateDigest(digestCalculator, content);
                content.close();
            }
            catch (IOException e)
            {
                throw ExpUtil.createIllegalState("unable to open content: " + e.getMessage(), e);
            }
        }
    if (previousChainHash != null)        {
            return ERSUtil.concatPreviousHashes(digestCalculator, previousChainHash, hash) {
    }
    return hash
    }

}