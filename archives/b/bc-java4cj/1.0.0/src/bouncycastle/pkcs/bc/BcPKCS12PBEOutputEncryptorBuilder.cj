// BcPKCS12PBEOutputEncryptorBuilder.cj — 自动翻译
// 源: org.bouncycastle.pkcs.bc.BcPKCS12PBEOutputEncryptorBuilder
// 模块: bouncycastle::pkcs::bc

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::pkcs::PKCS12PBEParams
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::BufferedBlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::ExtendedDigest
use bouncycastle::crypto::digests::SHA1Digest
use bouncycastle::crypto::generators::PKCS12ParametersGenerator
use bouncycastle::crypto::io::CipherOutputStream
use bouncycastle::crypto::paddings::PKCS7Padding
use bouncycastle::crypto::paddings::PaddedBufferedBlockCipher
use bouncycastle::operator::GenericKey
use bouncycastle::operator::OutputEncryptor
use std::io
use std::security

class BcPKCS12PBEOutputEncryptorBuilder {

    public func setIterationCount(iterationCount: Int64): BcPKCS12PBEOutputEncryptorBuilder {
    this.iterationCount = iterationCount
    return this
    }

    public func build(password: Array<final char>): OutputEncryptor {
    if (random == null)        {
            random = new SecureRandom() {
    }
    final byte[] salt = new byte[20]
    random.nextBytes(salt)
    final PKCS12PBEParams pbeParams = new PKCS12PBEParams(salt, iterationCount)
    let params: CipherParameters = PKCS12PBEUtils.createCipherParameters(algorithm, digest, engine.getBlockSize(), pbeParams, password)
    engine.init(true, params)
    return new OutputEncryptor()        {
            public AlgorithmIdentifier getAlgorithmIdentifier()
            {
                return new AlgorithmIdentifier(algorithm, pbeParams);
            }

            public OutputStream getOutputStream(OutputStream out)
            {
                return new CipherOutputStream(out, engine);
            }

            public GenericKey getKey()
            {
                return new GenericKey(new AlgorithmIdentifier(algorithm, pbeParams), PKCS12ParametersGenerator.PKCS12PasswordToBytes(password));
            }
        }
    }

    public func getAlgorithmIdentifier(): AlgorithmIdentifier {
    return AlgorithmIdentifier(algorithm, pbeParams)
    }

    public func getOutputStream(out: OutputStream): OutputStream {
    return CipherOutputStream(out, engine)
    }

    public func getKey(): GenericKey {
    return new GenericKey(new AlgorithmIdentifier(algorithm, pbeParams), PKCS12ParametersGenerator.PKCS12PasswordToBytes(password))
    }

}