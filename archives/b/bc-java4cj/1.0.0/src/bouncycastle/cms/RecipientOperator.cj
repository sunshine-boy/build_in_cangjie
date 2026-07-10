// RecipientOperator.cj — 自动翻译
// 源: org.bouncycastle.cms.RecipientOperator
// 模块: bouncycastle::cms

use bouncycastle::operator::InputAEADDecryptor
use bouncycastle::operator::InputDecryptor
use bouncycastle::operator::MacCalculator
use bouncycastle::util::io::TeeInputStream
use std::io

class RecipientOperator {

    public func getInputStream(dataIn: InputStream): InputStream {
    if (operator instanceof InputDecryptor)        {
            return ((InputDecryptor)operator).getInputStream(dataIn) {
    }
    else        {
            return new TeeInputStream(dataIn, ((MacCalculator)operator).getOutputStream());
        }
    }

    public func isAEADBased(): Bool {
    return (operator is InputAEADDecryptor)
    }

    public func getAADStream(): OutputStream {
    return ((InputAEADDecryptor)operator).getAADStream()
    }

    public func isMacBased(): Bool {
    return (operator is MacCalculator)
    }

    public func getMac(): Array<Int8> {
    if (operator instanceof MacCalculator)        {
            return ((MacCalculator)operator).getMac() {
    }
    else if (operator instanceof InputAEADDecryptor)        {
            return ((InputAEADDecryptor)operator).getMAC();
        }
    return null
    }

}