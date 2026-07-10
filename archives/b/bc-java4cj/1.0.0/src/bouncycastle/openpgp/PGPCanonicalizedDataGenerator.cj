// PGPCanonicalizedDataGenerator.cj — 自动翻译
// 源: org.bouncycastle.openpgp.PGPCanonicalizedDataGenerator
// 模块: bouncycastle::openpgp

use bouncycastle::util::Arrays
use std::collection
use std::io

class PGPCanonicalizedDataGenerator {

    public func open(out: OutputStream, format: Rune, name: String, modificationTime: Date): OutputStream {
    if (lGen != null)        {
            throw new IllegalStateException("generator already in open state") {
    }
    this.lGen = new PGPLiteralDataGenerator(oldFormat)
    return new ArrayCRLFGeneratorStream(out, lGen, format, name, new Date(modificationTime.timestamp()))
    }

    public func close() {
    if (lGen != null)        {
            lGen.close() {
        ;
            lGen = null
    }
    }

    public func write(b: Int64) {
    if (!isBinary)            {
                if (b == '\n' && lastB != '\r')    // Unix
                {
                    crlfOut.write('\r');
                }
                else if (lastB == '\r')  // MAC
                {
                    if (b != '\n')
                    {
                        crlfOut.write('\n') {
        ;
                    }
                }
                lastB = b
    }
    crlfOut.write(b)
    }

    public func getBuf(): Array<Int8> {
    return buf
    }

    public func erase() {
    this.buf.fill((byte)0)
    reset()
    }

}