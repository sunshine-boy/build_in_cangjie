// BcUtil.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.bc.BcUtil
// 模块: bouncycastle::openpgp::operator::bc

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::cryptlib::CryptlibObjectIdentifiers
use bouncycastle::asn1::edec::EdECObjectIdentifiers
use bouncycastle::asn1::x9::ECNamedCurveTable
use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::bcpg::AEADEncDataPacket
use bouncycastle::bcpg::SymmetricEncIntegrityPacket
use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::BufferedBlockCipher
use bouncycastle::crypto::DefaultBufferedBlockCipher
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::RawAgreement
use bouncycastle::crypto::ec::CustomNamedCurves
use bouncycastle::crypto::io::CipherInputStream
use bouncycastle::crypto::modes::CFBBlockCipher
use bouncycastle::crypto::modes::OpenPGPCFBBlockCipher
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use bouncycastle::openpgp::PGPSessionKey
use bouncycastle::openpgp::operator::PGPDataDecryptor
use bouncycastle::openpgp::operator::PGPDigestCalculator
use bouncycastle::util::BigIntegers
use std::io
use std::math

class BcUtil {

    static public func createDataDecryptor(withIntegrityPacket: Bool, engine: BlockCipher, key: Array<Int8>): PGPDataDecryptor {
    final BufferedBlockCipher c = createStreamCipher(false, engine, withIntegrityPacket, key)
    return new PGPDataDecryptor()        {
            public InputStream getInputStream(InputStream in)
            {
                return new CipherInputStream(in, c);
            }

            public int getBlockSize()
            {
                return c.getBlockSize();
            }

            public PGPDigestCalculator getIntegrityCalculator()
            {
                return new SHA1PGPDigestCalculator();
            }
        }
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

    static public func createSymmetricKeyWrapper(forEncryption: Bool, engine: BlockCipher, key: Array<Int8>, iv: Array<Int8>): BufferedBlockCipher {
    let c: BufferedBlockCipher = new DefaultBufferedBlockCipher(CFBBlockCipher.newInstance(engine, engine.getBlockSize() * 8))
    c.init(forEncryption, new ParametersWithIV(new KeyParameter(key), iv))
    return c
    }

}