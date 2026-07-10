// ERSFileData.cj — 自动翻译
// 源: org.bouncycastle.tsp.ers.ERSFileData
// 模块: bouncycastle::tsp::ers

use bouncycastle::operator::DigestCalculator
use std::io

class for {

    public func calculateHash(digestCalculator: DigestCalculator, previousChainHash: Array<Int8>): Array<Int8> {
    try        {
            InputStream contentStream = new FileInputStream(content);
            byte[] hash = ERSUtil.calculateDigest(digestCalculator, contentStream);
            contentStream.close();

            if (previousChainHash != null)
            {
                return ERSUtil.concatPreviousHashes(digestCalculator, previousChainHash, hash);
            }

            return hash;
        }
    catch (IOException e)        {
            throw new IllegalStateException("unable to process " + content.absPath);
        }
    }

}