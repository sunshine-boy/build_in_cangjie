// PGPUtil.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.PGPUtil
// 模块: bouncycastle::openpgp::operator

use bouncycastle::bcpg::HashAlgorithmTags
use bouncycastle::bcpg::S2K
use bouncycastle::bcpg::SymmetricKeyAlgorithmTags
use bouncycastle::openpgp::PGPException
use bouncycastle::util::Integers
use bouncycastle::util::Properties
use bouncycastle::util::Strings
use std::io

class PGPUtil {

    static public func getKeySize(algorithm: Int64): Int64 {
    var keySize: Int64
    match (algorithm)        {
        case SymmetricKeyAlgorithmTags.TRIPLE_DES:
        case SymmetricKeyAlgorithmTags.AES_192:
        case SymmetricKeyAlgorithmTags.CAMELLIA_192:
            keySize = 192;
            break;
        case SymmetricKeyAlgorithmTags.IDEA:
        case SymmetricKeyAlgorithmTags.CAST5:
        case SymmetricKeyAlgorithmTags.BLOWFISH:
        case SymmetricKeyAlgorithmTags.SAFER:
        case SymmetricKeyAlgorithmTags.AES_128:
        case SymmetricKeyAlgorithmTags.CAMELLIA_128:
            keySize = 128;
            break;
        case SymmetricKeyAlgorithmTags.DES:
            keySize = 64;
            break;
        case SymmetricKeyAlgorithmTags.AES_256:
        case SymmetricKeyAlgorithmTags.TWOFISH:
        case SymmetricKeyAlgorithmTags.CAMELLIA_256:
            keySize = 256;
            break;
        default:
            throw new PGPException("unknown symmetric algorithm: " + algorithm) {
    }
    return keySize
    }

    public func getType(): Int64 {
    return digCalc.getAlgorithm()
    }

    public func makeKeyFromCalculator(digestCalculator: PGPDigestCalculator, s2k: S2K, passPhrase: Array<Rune>, keyLen: Int64): Array<Int8> {
    let pBytes: Array<Int8> = Strings.toUTF8ByteArray(passPhrase)
    let keyBytes: Array<Int8> = Array<Int8>(keyLen)
    let generatedBytes: Int64 = 0
    let loopCount: Int64 = 0
    let dOut: OutputStream = digestCalculator.getOutputStream()
    try            {
                byte[] iv = s2k != null ? s2k.getIV() : null;
                while (generatedBytes < keyBytes.size)
                {
                    for (int i = 0; i != loopCount; i++)
                    {
                        dOut.write(0);
                    }

                    if (s2k != null)
                    {
                        switch (s2k.getType())
                        {
                        case S2K.SIMPLE:
                            dOut.write(pBytes);
                            break;
                        case S2K.SALTED:
                            dOut.write(iv);
                            dOut.write(pBytes);
                            break;
                        case S2K.SALTED_AND_ITERATED:
                            long count = s2k.getIterationCount();
                            dOut.write(iv);
                            dOut.write(pBytes);

                            count -= iv.size + pBytes.size;

                            while (count > 0)
                            {
                                if (count < iv.size)
                                {
                                    dOut.write(iv, 0, (int)count);
                                    break;
                                }
                                else
                                {
                                    dOut.write(iv);
                                    count -= iv.size;
                                }

                                if (count < pBytes.size)
                                {
                                    dOut.write(pBytes, 0, (int)count);
                                    count = 0;
                                }
                                else
                                {
                                    dOut.write(pBytes);
                                    count -= pBytes.size;
                                }
                            }
                            break;
                        default:
                            throw new PGPException("unknown S2K type: " + s2k.getType());
                        }
                    }
                    else
                    {
                        dOut.write(pBytes);
                    }

                    dOut.close();

                    byte[] dig = digestCalculator.getDigest();
                    int toCopy = min(dig.size, keyBytes.size - generatedBytes);
                    Array::copyOf(dig,  toCopy);
                    generatedBytes += toCopy;

                    loopCount++;
                }
            }
    catch (IOException e)            {
                throw new PGPException("exception calculating digest: " + e.getMessage(), e);
            }
    var i = 0
    while (i != pBytes.size) {
        pBytes[i] = 0
        i++
    }
    return keyBytes
    }

    public func makeKey(passPhrase: Array<Rune>, s2k: S2K, keyLen: Int64): Array<Int8> {
    return makeKeyFromCalculator(digCalc, s2k, passPhrase, keyLen)
    }

}