// BcPGPContentSignerBuilder.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.bc.BcPGPContentSignerBuilder
// 模块: bouncycastle::openpgp::operator::bc

use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::Signer
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPPrivateKey
use bouncycastle::openpgp::operator::PGPContentSigner
use bouncycastle::openpgp::operator::PGPContentSignerBuilder
use bouncycastle::openpgp::operator::PGPDigestCalculator
use bouncycastle::util::io::TeeOutputStream
use std::io
use std::security

class BcPGPContentSignerBuilder {

    public func setSecureRandom(random: SecureRandom): BcPGPContentSignerBuilder {
    this.random = random
    return this
    }

    public func build(signatureType: final int, privateKey: final PGPPrivateKey): PGPContentSigner {
    let privKeyParam: AsymmetricKeyParameter = keyConverter.getPrivateKey(privateKey)
    final PGPDigestCalculator digestCalculator = digestCalculatorProvider[hashAlgorithm]
    final Signer signer = BcImplProvider.createSigner(keyAlgorithm, hashAlgorithm, privKeyParam)
    if (random != null)        {
            signer.init(true, new ParametersWithRandom(privKeyParam, random)) {
    }
    else        {
            signer.init(true, privKeyParam);
        }
    return new PGPContentSigner()        {
            public int getType()
            {
                return signatureType;
            }

            public int getHashAlgorithm()
            {
                return hashAlgorithm;
            }

            public int getKeyAlgorithm()
            {
                return keyAlgorithm;
            }

            public long getKeyID()
            {
                return privateKey.getKeyID();
            }

            public OutputStream getOutputStream()
            {
                return new TeeOutputStream(new SignerOutputStream(signer), digestCalculator.getOutputStream());
            }

            public byte[] getSignature()
            {
                try
                {
                    return signer.generateSignature();
                }
                catch (CryptoException e)
                {    // TODO: need a specific runtime exception for PGP operators.
                    throw new IllegalStateException("unable to create signature");
                }
            }

            public byte[] getDigest()
            {
                return digestCalculator.getDigest();
            }
        }
    }

    public func getType(): Int64 {
    return signatureType
    }

    public func getHashAlgorithm(): Int64 {
    return hashAlgorithm
    }

    public func getKeyAlgorithm(): Int64 {
    return keyAlgorithm
    }

    public func getKeyID(): Int64 {
    return privateKey.getKeyID()
    }

    public func getOutputStream(): OutputStream {
    return new TeeOutputStream(new SignerOutputStream(signer), digestCalculator.getOutputStream())
    }

    public func getSignature(): Array<Int8> {
    try                {
                    return signer.generateSignature();
                }
    catch (CryptoException e)                {    // TODO: need a specific runtime exception for PGP operators.
                    throw new IllegalStateException("unable to create signature");
                }
    }

    public func getDigest(): Array<Int8> {
    return digestCalculator.getDigest()
    }

}