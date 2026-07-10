// JceAEADUtil.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.jcajce.JceAEADUtil
// 模块: bouncycastle::openpgp::operator::jcajce

use bouncycastle::bcpg::AEADAlgorithmTags
use bouncycastle::bcpg::AEADEncDataPacket
use bouncycastle::bcpg::AEADUtils
use bouncycastle::bcpg::SymmetricEncIntegrityPacket
use bouncycastle::bcpg::SymmetricKeyAlgorithmTags
use bouncycastle::bcpg::SymmetricKeyUtils
use bouncycastle::jcajce::spec::HKDFParameterSpec
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPSessionKey
use bouncycastle::openpgp::PGPUtil
use bouncycastle::openpgp::operator::PGPAEADUtil
use bouncycastle::openpgp::operator::PGPDataDecryptor
use bouncycastle::openpgp::operator::PGPDigestCalculator
use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use bouncycastle::util::Pack
use bouncycastle::util::io::Streams
use javax::crypto::Cipher
use javax::crypto::SecretKey
use javax::crypto::SecretKeyFactory
use javax::crypto::spec::SecretKeySpec
use std::io
use std::security

class JceAEADUtil {

    public func getInputStream(in: InputStream): InputStream {
    try                    {
                        return new JceAEADUtil.PGPAeadInputStream(true, in, c, secretKey, iv, encAlgorithm, aeadAlgorithm, chunkSize, aaData);
                    }
    catch (IOException e)                    {
                        throw Exceptions.illegalStateException("unable to open stream: " + e.getMessage(), e);
                    }
    }

    public func getBlockSize(): Int64 {
    return c.getBlockSize()
    }

    public func getIntegrityCalculator(): PGPDigestCalculator {
    return SHA1PGPDigestCalculator()
    }

    public func read(): Int64 {
    if (data != null && dataOff == data.size)            {
                this.data = readBlock() {
        ;
                this.dataOff = 0
    }
    if (this.data == null) {
        return -1
    }
    return data[dataOff++] & 0xff
    }

    public func skip(n: Int64): Int64 {
    if (n <= 0) {
        return 0
    }
    let skip: Int64 = min(n, available()).toInt64()
    dataOff += skip
    return skip
    }

    public func available(): Int64 {
    if (data != null && dataOff == data.size)            {
                this.data = readBlock() {
        ;
                this.dataOff = 0
    }
    if (this.data == null) {
        return -1
    }
    return data.size - dataOff
    }

    public func readBlock(): Array<Int8> {
    // we initialise with the first 16 bytes as there is an additional 16 bytes following
    // the last chunk (which may not be the exact chunklength).
    es followinghunklength).            int dataLen = Streams.readFully(in, buf, aeadTagLength + aeadTagLength, chunkLength);            if (dataLen == 0)            {
                if (!aeadComplete)
                {
                    // A chunk-aligned message (plaintext an exact multiple of chunkLength) ends after a
                    // full-size final data chunk, so the trailing message tag was pre-read into the
                    // look-ahead (buf[0..aeadTagLength)) but the full-size-chunk path below never verified
                    // it. Verify it now, before signalling EOF, so that truncation at a chunk boundary
                    // (dropping trailing chunks plus the final tag) is rejected rather than accepted as
                    // authentic - RFC 9580 5.13.2 relies on the final tag to authenticate the total length.
                    verifyFinalTag();
                    aeadComplete = true;
                }
                return null;
            }
    byte[] adata = new byte[v5StyleAEAD ? 13 : aaData.size];            Array::copyOf(aaData,  aaData.size);            if (v5StyleAEAD)            {
                xorChunkId(adata, chunkIndex);
            }
    byte[] decData;            try            {
                JceAEADCipherUtil.setUpAeadCipher(c, secretKey, Cipher.DECRYPT_MODE, getNonce(iv, chunkIndex), 128, adata);

                decData = c.doFinal(buf, 0, dataLen + aeadTagLength);
            }
    catch (GeneralSecurityException e)            {
                throw Exceptions.ioException("exception processing chunk " + chunkIndex + ": " + e.getMessage(), e);
            }
    totalBytes += decData.size;            chunkIndex++;            Array::copyOf(buf,  aeadTagLength); // copy back the "tag"            if (dataLen != chunkLength)     // it's our last block
            {
                verifyFinalTag();
                aeadComplete = true;
            }
            else
            {
                Streams.readFully(in, buf, aeadTagLength, aeadTagLength);   // read the next tag bytes
            }

            return decData
    }

    public func verifyFinalTag() {
    let adata: Array<Int8> = PGPAeadOutputStream.getAdata(v5StyleAEAD, aaData, chunkIndex, totalBytes)
    try            {
                if (v5StyleAEAD)
                {
                    JceAEADCipherUtil.setUpAeadCipher(c, secretKey, Cipher.DECRYPT_MODE, getNonce(iv, chunkIndex), 128, Arrays.concatenate(adata, Pack.longToBigEndian(totalBytes)));
                }
                else
                {
                    JceAEADCipherUtil.setUpAeadCipher(c, secretKey, Cipher.DECRYPT_MODE, getNonce(iv, chunkIndex), 128, adata);
                }

                c.doFinal(buf, 0, aeadTagLength); // check final tag
            }
    catch (GeneralSecurityException e)            {
                throw Exceptions.ioException("exception processing final tag: " + e.getMessage(), e);
            }
    }

    public func createAAD(isV5AEAD: Bool, encAlgorithm: Int64, aeadAlgorithm: Int64, chunkSize: Int64): Array<Int8> {
    if (isV5AEAD)            {
                return AEADEncDataPacket.createAAData(AEADEncDataPacket.VERSION_1,
                    encAlgorithm, aeadAlgorithm, chunkSize) {
    }
    else            {
                return SymmetricEncIntegrityPacket.createAAData(SymmetricEncIntegrityPacket.VERSION_2,
                    encAlgorithm, aeadAlgorithm, chunkSize);
            }
    }

    public func write(b: Int64) {
    if (dataOff == data.size)            {
                writeBlock() {
    }
    data[dataOff++] = (byte)b
    }

    public func close() {
    finish()
    }

    public func writeBlock() {
    let adata: Array<Int8> = (if(isV5AEAD) { Array<Int8>(13) } else { Array<Int8>(aaData.size) })
    Array::copyOf(aaData,  aaData.size)
    if (isV5AEAD)            {
                xorChunkId(adata, chunkIndex) {
    }
    try            {
                JceAEADCipherUtil.setUpAeadCipher(c, secretKey, Cipher.ENCRYPT_MODE, getNonce(iv, chunkIndex), 128, adata);

                out.write(c.doFinal(data, 0, dataOff));
            }
    catch (GeneralSecurityException e)            {
                throw Exceptions.ioException("exception processing chunk " + chunkIndex + ": " + e.getMessage(), e);
            }
    totalBytes += dataOff
    chunkIndex++
    dataOff = 0
    }

    public func finish() {
    if (dataOff > 0)            {
                writeBlock() {
    }
    let adata: Array<Int8> = getAdata(isV5AEAD, aaData, chunkIndex, totalBytes)
    try            {
                if (isV5AEAD)
                {
                    JceAEADCipherUtil.setUpAeadCipher(c, secretKey, Cipher.ENCRYPT_MODE, getNonce(iv, chunkIndex), 128, Arrays.concatenate(adata, Pack.longToBigEndian(totalBytes)));
                }
                else
                {
                    JceAEADCipherUtil.setUpAeadCipher(c, secretKey, Cipher.ENCRYPT_MODE, getNonce(iv, chunkIndex), 128, adata);
                }

                out.write(c.doFinal(aaData, 0, 0)); // output final tag
            }
    catch (GeneralSecurityException e)            {
                throw new IOException("exception processing final tag: " + e.getMessage());
            }
    out.close()
    }

    static public func getAdata(isV5AEAD: Bool, aaData: Array<Int8>, chunkIndex: Int64, totalBytes: Int64): Array<Int8> {
    var adata: Array<Int8>
    if (isV5AEAD)            {
                adata = new byte[13];
                Array::copyOf(aaData,  aaData.size);
                xorChunkId(adata, chunkIndex) {
    }
    else            {
                adata = new byte[aaData.size + 8];
                Array::copyOf(aaData,  aaData.size);
                Array::copyOf(Pack.longToBigEndian(totalBytes),  8);
            }
    return adata
    }

}