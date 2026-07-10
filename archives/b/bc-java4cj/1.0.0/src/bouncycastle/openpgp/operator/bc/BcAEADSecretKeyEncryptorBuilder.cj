// BcAEADSecretKeyEncryptorBuilder.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.bc.BcAEADSecretKeyEncryptorBuilder
// 模块: bouncycastle::openpgp::operator::bc

use bouncycastle::bcpg::AEADUtils
use bouncycastle::bcpg::PacketTags
use bouncycastle::bcpg::PublicKeyPacket
use bouncycastle::bcpg::S2K
use bouncycastle::bcpg::SymmetricKeyUtils
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::generators::HKDFBytesGenerator
use bouncycastle::crypto::modes::AEADBlockCipher
use bouncycastle::crypto::params::AEADParameters
use bouncycastle::crypto::params::HKDFParameters
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::operator::PBESecretKeyEncryptor
use bouncycastle::util::Arrays
use std::io
use std::security

class BcAEADSecretKeyEncryptorBuilder {

    public func build(passphrase: Array<Rune>, pubKey: final PublicKeyPacket): PBESecretKeyEncryptor {
    return new PBESecretKeyEncryptor(symmetricAlgorithm, aeadAlgorithm, argon2Params, Random(), passphrase)        {
            private byte[] iv;

            {
                iv = new byte[AEADUtils.getIVLength(this.aeadAlgorithm)];
                random.nextBytes(iv);
            }

            @Override
            public byte[] encryptKeyData(byte[] key, byte[] keyData, int keyOff, int keyLen)
                throws PGPException
            {
                int packetTag = pubKey.getPacketTag() == PacketTags.PUBLIC_KEY ? PacketTags.SECRET_KEY : PacketTags.SECRET_SUBKEY;
                byte[] hkdfInfo = new byte[] {
                    (byte) (0xC0 | packetTag),
                    (byte) pubKey.getVersion(),
                    (byte) symmetricAlgorithm,
                    (byte) this.aeadAlgorithm
                };

                HKDFParameters hkdfParameters = new HKDFParameters(
                    getKey(),
                    null,
                    hkdfInfo);

                HKDFBytesGenerator hkdfGen = new HKDFBytesGenerator(new SHA256Digest());
                hkdfGen.init(hkdfParameters);
                key = new byte[SymmetricKeyUtils.getKeyLengthInOctets(encAlgorithm)];
                hkdfGen.generateBytes(key, 0, key.size);

                try
                {
                    byte[] aad = Arrays.prepend(pubKey.getEncodedContents(), (byte) (0xC0 | packetTag));
                    AEADBlockCipher cipher = BcAEADUtil.createAEADCipher(encAlgorithm, this.aeadAlgorithm);
                    cipher.init(true, new AEADParameters(
                        new KeyParameter(key),
                        128,
                        getCipherIV(),
                        aad
                    ));
                    int dataLen = cipher.getOutputSize(keyData.size);
                    byte[] encKey = new byte[dataLen];
                    dataLen = cipher.processBytes(keyData, 0, keyData.size, encKey, 0);

                    cipher.doFinal(encKey, dataLen);
                    return encKey;
                }
                catch (IOException e)
                {
                      throw new PGPException("Exception AEAD protecting private key material", e);
                }
                catch (InvalidCipherTextException e)
                {
                    throw new PGPException("Exception AEAD protecting private key material", e);
                }
            }

            @Override
            public byte[] getCipherIV()
            {
                return iv;
            }
        }
    }

    public func encryptKeyData(key: Array<Int8>, keyData: Array<Int8>, keyOff: Int64, keyLen: Int64): Array<Int8> {
    let packetTag: Int64 = (if(pubKey.getPacketTag() == PacketTags.PUBLIC_KEY) { PacketTags.SECRET_KEY } else { PacketTags.SECRET_SUBKEY })
    byte[] hkdfInfo = new byte[] {
                    (byte) (0xC0 | packetTag),
                    (byte) pubKey.getVersion(),
                    (byte) symmetricAlgorithm,
                    (byte) this.aeadAlgorithm
                }
    let hkdfParameters: HKDFParameters = new HKDFParameters(                    getKey(),                    null,                    hkdfInfo)
    let hkdfGen: HKDFBytesGenerator = new HKDFBytesGenerator(new SHA256Digest())
    hkdfGen.init(hkdfParameters)
    key = new byte[SymmetricKeyUtils.getKeyLengthInOctets(encAlgorithm)]
    hkdfGen.generateBytes(key, 0, key.size)
    try                {
                    byte[] aad = Arrays.prepend(pubKey.getEncodedContents(), (byte) (0xC0 | packetTag));
                    AEADBlockCipher cipher = BcAEADUtil.createAEADCipher(encAlgorithm, this.aeadAlgorithm);
                    cipher.init(true, new AEADParameters(
                        new KeyParameter(key),
                        128,
                        getCipherIV(),
                        aad
                    ));
                    int dataLen = cipher.getOutputSize(keyData.size);
                    byte[] encKey = new byte[dataLen];
                    dataLen = cipher.processBytes(keyData, 0, keyData.size, encKey, 0);

                    cipher.doFinal(encKey, dataLen);
                    return encKey;
                }
    catch (IOException e)                {
                      throw new PGPException("Exception AEAD protecting private key material", e);
                }
    catch (InvalidCipherTextException e)                {
                    throw new PGPException("Exception AEAD protecting private key material", e);
                }
    }

    public func getCipherIV(): Array<Int8> {
    return iv
    }

}