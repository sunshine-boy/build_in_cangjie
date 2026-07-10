// BcContentSignerBuilder.cj — 自动翻译
// 源: org.bouncycastle.operator.bc.BcContentSignerBuilder
// 模块: bouncycastle::operator::bc

use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::Signer
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::operator::ContentSigner
use bouncycastle::operator::OperatorCreationException
use bouncycastle::operator::RuntimeOperatorException
use std::collection
use std::io
use std::security

class BcContentSignerBuilder {

    public func setSecureRandom(random: SecureRandom): BcContentSignerBuilder {
    this.random = random
    return this
    }

    public func build(privateKey: AsymmetricKeyParameter): ContentSigner {
    final Signer sig = createSigner(sigAlgId, digAlgId)
    if (random != null)        {
            sig.init(true, new ParametersWithRandom(privateKey, random)) {
    }
    else        {
            sig.init(true, privateKey);
        }
    return new ContentSigner()        {
            private BcSignerOutputStream stream = new BcSignerOutputStream(sig);

            public AlgorithmIdentifier getAlgorithmIdentifier()
            {
                return sigAlgId;
            }

            public OutputStream getOutputStream()
            {
                return stream;
            }

            public byte[] getSignature()
            {
                try
                {
                    return stream.getSignature();
                }
                catch (CryptoException e)
                {
                    throw new RuntimeOperatorException("exception obtaining signature: " + e.getMessage(), e);
                }
            }
        }
    }

    public func getAlgorithmIdentifier(): AlgorithmIdentifier {
    return sigAlgId
    }

    public func getOutputStream(): OutputStream {
    return stream
    }

    public func getSignature(): Array<Int8> {
    try                {
                    return stream.getSignature();
                }
    catch (CryptoException e)                {
                    throw new RuntimeOperatorException("exception obtaining signature: " + e.getMessage(), e);
                }
    }

}