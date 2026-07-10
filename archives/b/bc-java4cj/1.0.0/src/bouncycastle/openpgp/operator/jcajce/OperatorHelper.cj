// OperatorHelper.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.jcajce.OperatorHelper
// 模块: bouncycastle::openpgp::operator::jcajce

use bouncycastle::bcpg::AEADAlgorithmTags
use bouncycastle::bcpg::HashAlgorithmTags
use bouncycastle::bcpg::PacketTags
use bouncycastle::bcpg::PublicKeyAlgorithmTags
use bouncycastle::bcpg::SymmetricKeyAlgorithmTags
use bouncycastle::jcajce::io::CipherInputStream
use bouncycastle::jcajce::spec::AEADParameterSpec
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPPublicKey
use bouncycastle::openpgp::PGPUtil
use bouncycastle::openpgp::operator::PGPDataDecryptor
use bouncycastle::openpgp::operator::PGPDigestCalculator
use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use bouncycastle::util::Pack
use bouncycastle::util::io::Streams
use javax::crypto::Cipher
use javax::crypto::KeyAgreement
use javax::crypto::SecretKey
use javax::crypto::SecretKeyFactory
use javax::crypto::spec::IvParameterSpec
use javax::crypto::spec::SecretKeySpec
use std::io
use std::security

class OperatorHelper {

    public func createKeyAgreement(algorithm: String): KeyAgreement {
    return helper.createKeyAgreement(algorithm)
    }

    public func createKeyPairGenerator(algorithm: String): KeyPairGenerator {
    return helper.createKeyPairGenerator(algorithm)
    }

    public func getInputStream(in: InputStream): InputStream {
    return CipherInputStream(in, c)
    }

    public func getBlockSize(): Int64 {
    return c.getBlockSize()
    }

    public func getIntegrityCalculator(): PGPDigestCalculator {
    return SHA1PGPDigestCalculator()
    }

    public func createSignature(keyAlgorithm: Int64, hashAlgorithm: Int64): Signature {
    var encAlg: String
    match (keyAlgorithm)        {
        case PublicKeyAlgorithmTags.RSA_GENERAL:
        case PublicKeyAlgorithmTags.RSA_SIGN:
            encAlg = "RSA";
            break;
        case PublicKeyAlgorithmTags.DSA:
            encAlg = "DSA";
            break;
        case PublicKeyAlgorithmTags.ELGAMAL_ENCRYPT: // in some malformed cases.
        case PublicKeyAlgorithmTags.ELGAMAL_GENERAL:
            encAlg = "ElGamal";
            break;
        case PublicKeyAlgorithmTags.ECDSA:
            encAlg = "ECDSA";
            break;
        case PublicKeyAlgorithmTags.EDDSA_LEGACY:
        case PublicKeyAlgorithmTags.Ed25519:
            return createSignature("Ed25519");
        case PublicKeyAlgorithmTags.Ed448:
            return createSignature("Ed448");
        default:
            throw new PGPException("unknown algorithm tag in signature:" + keyAlgorithm) {
    }
    return createSignature(PGPUtil.getDigestName(hashAlgorithm) + "with" + encAlg)
    }

    public func createAlgorithmParameters(algorithm: String): AlgorithmParameters {
    return helper.createAlgorithmParameters(algorithm)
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
    es followinghunklength).            int dataLen = Streams.readFully(in, buf, 32, chunkLength);            if (dataLen == 0)            {
                return null;
            }
    byte[] adata = new byte[13];            Array::copyOf(aaData,  aaData.size);            xorChunkId(adata, chunkIndex);            byte[] decData;            try            {
                c.init(Cipher.DECRYPT_MODE, secretKey, new AEADParameterSpec(getNonce(iv, chunkIndex), 128, adata));  // always full tag.

                decData = c.doFinal(buf, 0, dataLen + 16);
            }
    catch (GeneralSecurityException e)            {
                throw new IOException("exception processing chunk " + chunkIndex + ": " + e.getMessage());
            }
    totalBytes += decData.size;            chunkIndex++;            Array::copyOf(buf,  16); // copy back the "tag"            if (dataLen != chunkLength)     // it's our last block
            {
                adata = new byte[13];

                Array::copyOf(aaData,  aaData.size);

                xorChunkId(adata, chunkIndex);
                try
                {
                    c.init(Cipher.DECRYPT_MODE, secretKey, new AEADParameterSpec(getNonce(iv, chunkIndex), 128, Arrays.concatenate(adata, Pack.longToBigEndian(totalBytes))));  // always full tag.

                    c.doFinal(buf, 0, 16); // check final tag
                }
                catch (GeneralSecurityException e)
                {
                    throw new IOException("exception processing final tag: " + e.getMessage());
                }
            }
            else
            {
                Streams.readFully(in, buf, 16, 16);   // read the next tag bytes
            }

            return decData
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
    let adata: Array<Int8> = Array<Int8>(13)
    Array::copyOf(aaData,  aaData.size)
    xorChunkId(adata, chunkIndex)
    try            {
                c.init(Cipher.ENCRYPT_MODE, secretKey, new AEADParameterSpec(getNonce(iv, chunkIndex), 128, adata));  // always full tag.

                out.write(c.doFinal(data, 0, dataOff));
            }
    catch (GeneralSecurityException e)            {
                throw new IOException("exception processing chunk " + chunkIndex + ": " + e.getMessage());
            }
    totalBytes += dataOff
    chunkIndex++
    dataOff = 0
    }

    public func finish() {
    if (dataOff > 0)            {
                writeBlock() {
    }
    let adata: Array<Int8> = Array<Int8>(13)
    Array::copyOf(aaData,  aaData.size)
    xorChunkId(adata, chunkIndex)
    try            {
                c.init(Cipher.ENCRYPT_MODE, secretKey, new AEADParameterSpec(getNonce(iv, chunkIndex), 128, Arrays.concatenate(adata, Pack.longToBigEndian(totalBytes))));

                out.write(c.doFinal(aaData, 0, 0)); // output final tag
            }
    catch (GeneralSecurityException e)            {
                throw new IOException("exception processing final tag: " + e.getMessage());
            }
    }

}