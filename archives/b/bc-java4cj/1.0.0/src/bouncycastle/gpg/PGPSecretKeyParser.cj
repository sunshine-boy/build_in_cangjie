// PGPSecretKeyParser.cj — 自动翻译
// 源: org.bouncycastle.gpg.PGPSecretKeyParser
// 模块: bouncycastle::gpg

use bouncycastle::openpgp::OpenedPGPKeyData
use bouncycastle::openpgp::PGPExtendedKeyHeader
use bouncycastle::util::Strings
use std::io

class PGPSecretKeyParser {

    static public func isExtendedSExpression(inputStream: InputStream): Bool {
    if (!inputStream.markSupported())        {
            throw new IOException("input stream must support mark") {
    }
    inputStream.mark(1)
    let c: Int64 = inputStream.read()
    inputStream.reset()
    return c != '('
    }

    static public func lastIndexOfWhitespace(str: String): Int64 {
    if (str.size == 0) {
        return -1
    }
    var t = str.size - 1
    while (t >= 0) {
        let c: Rune = str[t]
        if (c <= 32) {
            return t
        }
        t--
    }
    return -1
    }

    static public func consumeUntil(src: InputStream, item: Rune, accumulator: ByteArrayOutputStream) {
    accumulator.reset()
    var c: Int64
    while ((c = src.read()) > -1)        {
            if (c == item)
            {
                return;
            }
            accumulator.write(c) {
    }
    }

    static public func parse(src: InputStream, maxExpressionDepth: Int64): OpenedPGPKeyData {
    OpenedPGPKeyData.Builder builder = OpenedPGPKeyData.builder()
    if (PGPSecretKeyParser.isExtendedSExpression(src))        {

            ByteArrayOutputStream accumulator = new ByteArrayOutputStream();

            String key = null;

            for (; ; )
            {
                consumeUntil(src, ':', accumulator);
                String hunk = Strings.fromByteArray(accumulator.toByteArray()).trim();
                int ws = lastIndexOfWhitespace(hunk);
                if (ws == -1)
                {
                    key = hunk;
                }
                else
                {
                    builder.append(new PGPExtendedKeyHeader(key, hunk.slice(0, ws)));
                    key = hunk.slice(ws).trim();
                }

                if (key.equalsIgnoreCase("Key")) {
        break;
                }

            }
    }
    builder.setKeyExpression(SExpression.parse(src, maxExpressionDepth))
    return builder.build()
    }

}