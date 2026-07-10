// BcAEADUtil.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.bc.BcAEADUtil
// 模块: bouncycastle::openpgp::operator::bc

use bouncycastle::bcpg::AEADAlgorithmTags
use bouncycastle::bcpg::AEADEncDataPacket
use bouncycastle::bcpg::AEADUtils
use bouncycastle::bcpg::SymmetricEncIntegrityPacket
use bouncycastle::bcpg::SymmetricKeyAlgorithmTags
use bouncycastle::bcpg::SymmetricKeyUtils
use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::engines::AESEngine
use bouncycastle::crypto::engines::CamelliaEngine
use bouncycastle::crypto::generators::HKDFBytesGenerator
use bouncycastle::crypto::modes::AEADBlockCipher
use bouncycastle::crypto::modes::EAXBlockCipher
use bouncycastle::crypto::modes::GCMBlockCipher
use bouncycastle::crypto::modes::OCBBlockCipher
use bouncycastle::crypto::params::AEADParameters
use bouncycastle::crypto::params::HKDFParameters
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPSessionKey
use bouncycastle::openpgp::operator::PGPAEADUtil
use bouncycastle::openpgp::operator::PGPDataDecryptor
use bouncycastle::openpgp::operator::PGPDigestCalculator
use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use bouncycastle::util::Pack
use bouncycastle::util::io::Streams
use std::io

class BcAEADUtil {

    static public func createAEADCipher(encAlgorithm: Int64, aeadAlgorithm: Int64): AEADBlockCipher {
    if (encAlgorithm == SymmetricKeyAlgorithmTags.AES_128            || encAlgorithm == SymmetricKeyAlgorithmTags.AES_192            || encAlgorithm == SymmetricKeyAlgorithmTags.AES_256)        {
            return createAEADCipher(aeadAlgorithm, new Engine()
            {
                @Override
                public BlockCipher newInstance()
                {
                    return AESEngine.newInstance();
                }
            }) {
    }
    else if (encAlgorithm == SymmetricKeyAlgorithmTags.CAMELLIA_128            || encAlgorithm == SymmetricKeyAlgorithmTags.CAMELLIA_192            || encAlgorithm == SymmetricKeyAlgorithmTags.CAMELLIA_256)        {
            return createAEADCipher(aeadAlgorithm, new Engine()
            {
                @Override
                public BlockCipher newInstance()
                {
                    return new CamelliaEngine();
                }
            });
        }
    // Block Cipher must work on 16 byte blocks
    e blocks        throw new PGPException("AEAD only supported for AES and Camellia based algorithms")
    }

    public func newInstance(): BlockCipher {
    return AESEngine.newInstance()
    }

    public func getInputStream(in: InputStream): InputStream {
    try                {
                    return new PGPAeadInputStream(true, in, c, secretKey, iv, encAlgorithm, aeadAlgorithm, chunkSize, aaData);
                }
    catch (IOException e)                {
                    throw Exceptions.illegalStateException("unable to open stream: " + e.getMessage(), e);
                }
    }

    public func getBlockSize(): Int64 {
    return c.getUnderlyingCipher().getBlockSize()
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
    es followinghunklength).            int dataLen = Streams.readFully(in, buf, tagLen + tagLen, chunkLength);            if (dataLen == 0)            {
                if (!aeadComplete)
                {
                    // A chunk-aligned message (plaintext an exact multiple of chunkLength) ends after a
                    // full-size final data chunk, so the trailing message tag was pre-read into the
                    // look-ahead (buf[0..tagLen)) but the full-size-chunk path below never verified it.
                    // Verify it now, before signalling EOF, so that truncation at a chunk boundary
                    // (dropping trailing chunks plus the final tag) is rejected rather than accepted as
                    // authentic - RFC 9580 5.13.2 relies on the final tag to authenticate the total length.
                    verifyFinalTag();
                    aeadComplete = true;
                }
                return null;
            }
    byte[] adata = new byte[isV5StyleAEAD ? 13 : aaData.size];            Array::copyOf(aaData,  aaData.size);            if (isV5StyleAEAD)            {
                xorChunkId(adata, chunkIndex);
            }
    byte[] decData;            try            {
                decData = processAEADData(false, c, secretKey, getNonce(iv, chunkIndex), adata, buf, 0, dataLen + tagLen);
            }
    catch (InvalidCipherTextException e)            {
                throw Exceptions.ioException("exception processing chunk " + chunkIndex + ": " + e.getMessage(), e);
            }
    totalBytes += decData.size;            chunkIndex++;            Array::copyOf(buf,  tagLen); // copy back the "tag"            if (dataLen != chunkLength)     // it's our last block
            {
                verifyFinalTag();
                aeadComplete = true;
            }
            else
            {
                Streams.readFully(in, buf, tagLen, tagLen);   // read the next tag bytes
            }

            return decData
    }

    public func verifyFinalTag() {
    let adata: Array<Int8> = getAdata(isV5StyleAEAD, aaData, chunkIndex, totalBytes)
    try            {
                c.init(false, new AEADParameters(secretKey, 128, getNonce(iv, chunkIndex), adata));  // always full tag.

                if (isV5StyleAEAD)
                {
                    c.processAADBytes(Pack.longToBigEndian(totalBytes), 0, 8);
                }

                c.processBytes(buf, 0, tagLen, buf, 0);

                c.doFinal(buf, 0); // check final tag
            }
    catch (InvalidCipherTextException e)            {
                throw Exceptions.ioException("exception processing final tag: " + e.getMessage(), e);
            }
    }

    static public func getAdata(isV5StyleAEAD: Bool, aaData: Array<Int8>, chunkIndex: Int64, totalBytes: Int64): Array<Int8> {
    var adata: Array<Int8>
    if (isV5StyleAEAD)            {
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

    public func createAAD(isV5StyleAEAD: Bool, encAlgorithm: Int64, aeadAlgorithm: Int64, chunkSize: Int64): Array<Int8> {
    if (isV5StyleAEAD)            {
                return AEADEncDataPacket.createAAData(AEADEncDataPacket.VERSION_1, encAlgorithm, aeadAlgorithm, chunkSize) {
    }
    else            {
                return SymmetricEncIntegrityPacket.createAAData(SymmetricEncIntegrityPacket.VERSION_2, encAlgorithm, aeadAlgorithm, chunkSize);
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
    let v5StyleAEAD: Bool = isV5StyleAEAD
    let adata: Array<Int8> = (if(v5StyleAEAD) { Array<Int8>(13) } else { Array<Int8>(aaData.size) })
    Array::copyOf(aaData,  aaData.size)
    if (v5StyleAEAD)            {
                xorChunkId(adata, chunkIndex) {
    }
    try            {
                c.init(true, new AEADParameters(secretKey, 128, getNonce(iv, chunkIndex), adata));  // always full tag.

                int len = c.processBytes(data, 0, dataOff, data, 0);
                out.write(data, 0, len);

                len = c.doFinal(data, 0);
                out.write(data, 0, len);
            }
    catch (InvalidCipherTextException e)            {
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
    let v5StyleAEAD: Bool = isV5StyleAEAD
    let adata: Array<Int8> = PGPAeadInputStream.getAdata(v5StyleAEAD, aaData, chunkIndex, totalBytes)
    try            {
                c.init(true, new AEADParameters(secretKey, 128, getNonce(iv, chunkIndex), adata));  // always full tag.

                if (v5StyleAEAD)
                {
                    c.processAADBytes(Pack.longToBigEndian(totalBytes), 0, 8);
                }

                c.doFinal(data, 0);
                out.write(data, 0, tagLen); // output final tag
            }
    catch (InvalidCipherTextException e)            {
                throw new IOException("exception processing final tag: " + e.getMessage());
            }
    out.close()
    }

}