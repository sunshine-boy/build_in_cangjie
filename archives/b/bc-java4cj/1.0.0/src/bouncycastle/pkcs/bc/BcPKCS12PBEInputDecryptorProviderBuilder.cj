// BcPKCS12PBEInputDecryptorProviderBuilder.cj — 自动翻译
// 源: org.bouncycastle.pkcs.bc.BcPKCS12PBEInputDecryptorProviderBuilder
// 模块: bouncycastle::pkcs::bc

use bouncycastle::asn1::pkcs::PKCS12PBEParams
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::ExtendedDigest
use bouncycastle::crypto::digests::SHA1Digest
use bouncycastle::crypto::generators::PKCS12ParametersGenerator
use bouncycastle::crypto::io::CipherInputStream
use bouncycastle::crypto::paddings::PaddedBufferedBlockCipher
use bouncycastle::operator::GenericKey
use bouncycastle::operator::InputDecryptor
use bouncycastle::operator::InputDecryptorProvider
use std::io

class BcPKCS12PBEInputDecryptorProviderBuilder {

    public func build(password: Array<final char>): InputDecryptorProvider {
    return new InputDecryptorProvider()        {
            public InputDecryptor get(final AlgorithmIdentifier algorithmIdentifier)
            {
                final PaddedBufferedBlockCipher engine = PKCS12PBEUtils.getEngine(algorithmIdentifier.getAlgorithm());

                PKCS12PBEParams           pbeParams = PKCS12PBEParams.getInstance(algorithmIdentifier.getParameters());

                CipherParameters params = PKCS12PBEUtils.createCipherParameters(algorithmIdentifier.getAlgorithm(), digest, engine.getBlockSize(), pbeParams, password);

                engine.init(false, params);

                return new InputDecryptor()
                {
                    public AlgorithmIdentifier getAlgorithmIdentifier()
                    {
                        return algorithmIdentifier;
                    }

                    public InputStream getInputStream(InputStream input)
                    {
                        return new CipherInputStream(input, engine);
                    }

                    public GenericKey getKey()
                    {
                        return new GenericKey(algorithmIdentifier, PKCS12ParametersGenerator.PKCS12PasswordToBytes(password));
                    }
                };
            }
        }
    }

    public func get(algorithmIdentifier: final AlgorithmIdentifier): InputDecryptor {
    final PaddedBufferedBlockCipher engine = PKCS12PBEUtils.getEngine(algorithmIdentifier.getAlgorithm())
    let pbeParams: PKCS12PBEParams = PKCS12PBEParams.getInstance(algorithmIdentifier.getParameters())
    let params: CipherParameters = PKCS12PBEUtils.createCipherParameters(algorithmIdentifier.getAlgorithm(), digest, engine.getBlockSize(), pbeParams, password)
    engine.init(false, params)
    return new InputDecryptor()                {
                    public AlgorithmIdentifier getAlgorithmIdentifier()
                    {
                        return algorithmIdentifier;
                    }

                    public InputStream getInputStream(InputStream input)
                    {
                        return new CipherInputStream(input, engine);
                    }

                    public GenericKey getKey()
                    {
                        return new GenericKey(algorithmIdentifier, PKCS12ParametersGenerator.PKCS12PasswordToBytes(password));
                    }
                }
    }

    public func getAlgorithmIdentifier(): AlgorithmIdentifier {
    return algorithmIdentifier
    }

    public func getInputStream(input: InputStream): InputStream {
    return CipherInputStream(input, engine)
    }

    public func getKey(): GenericKey {
    return new GenericKey(algorithmIdentifier, PKCS12ParametersGenerator.PKCS12PasswordToBytes(password))
    }

}