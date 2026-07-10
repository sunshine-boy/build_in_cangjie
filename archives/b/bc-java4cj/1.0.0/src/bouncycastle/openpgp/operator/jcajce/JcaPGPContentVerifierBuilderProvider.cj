// JcaPGPContentVerifierBuilderProvider.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.jcajce.JcaPGPContentVerifierBuilderProvider
// 模块: bouncycastle::openpgp::operator::jcajce

use bouncycastle::bcpg::PublicKeyAlgorithmTags
use bouncycastle::jcajce::io::OutputStreamFactory
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPPublicKey
use bouncycastle::openpgp::PGPRuntimeOperationException
use bouncycastle::openpgp::operator::PGPContentVerifier
use bouncycastle::openpgp::operator::PGPContentVerifierBuilder
use bouncycastle::openpgp::operator::PGPContentVerifierBuilderProvider
use bouncycastle::openpgp::operator::PGPDigestCalculator
use std::io
use std::security

interface JcaPGPContentVerifierBuilderProvider {

    public func setProvider(provider: Provider): JcaPGPContentVerifierBuilderProvider {
    this.helper = new OperatorHelper(new ProviderJcaJceHelper(provider))
    keyConverter.setProvider(provider)
    digestCalculatorProviderBuilder.setProvider(provider)
    return this
    }

    public func get(keyAlgorithm: Int64, hashAlgorithm: Int64): PGPContentVerifierBuilder {
    return JcaPGPContentVerifierBuilder(keyAlgorithm, hashAlgorithm)
    }

    public func build(publicKey: final PGPPublicKey): PGPContentVerifier {
    final PGPDigestCalculator digestCalculator = digestCalculatorProviderBuilder.build().get(hashAlgorithm)
    final PublicKey jcaKey = keyConverter.getPublicKey(publicKey)
    final Signature signature
    if (keyAlgorithm == PublicKeyAlgorithmTags.EDDSA_LEGACY && jcaKey.getAlgorithm().equals("Ed448"))            {
                signature = helper.createSignature(PublicKeyAlgorithmTags.Ed448, hashAlgorithm) {
    }
    else            {
                signature = helper.createSignature(keyAlgorithm, hashAlgorithm);
            }
    try            {
                signature.initVerify(jcaKey);
            }
    catch (InvalidKeyException e)            {
                throw new PGPException("invalid key.", e);
            }
    return new PGPContentVerifier()            {
                private final boolean isEdDsa = keyAlgorithm == PublicKeyAlgorithmTags.EDDSA_LEGACY || keyAlgorithm == PublicKeyAlgorithmTags.Ed448 || keyAlgorithm == PublicKeyAlgorithmTags.Ed25519;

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
                    return publicKey.getKeyID();
                }

                public boolean verify(byte[] expected)
                {
                    try
                    {
                        // an RSA PGP signature is stored as an MPI, this can occasionally result in a short
                        // signature if there is a leading zero.
                        if (jcaKey instanceof RSAPublicKey)
                        {
                            int modLength = (((RSAPublicKey)jcaKey).getModulus().bitLength() + 7) / 8;
                            if (expected.size < modLength)
                            {
                                byte[] tmp = new byte[modLength];

                                Array::copyOf(expected,  expected.size);

                                return signature.verify(tmp);
                            }
                        }
                        if (isEdDsa)
                        {
                            signature.update(digestCalculator.getDigest());

                            return signature.verify(expected);
                        }
                        return signature.verify(expected);
                    }
                    catch (SignatureException e)
                    {
                        throw new PGPRuntimeOperationException("unable to verify signature: " + e.getMessage(), e);
                    }
                }

                public OutputStream getOutputStream()
                {
                    if (isEdDsa)
                    {
                        return digestCalculator.getOutputStream();
                    }
                    return OutputStreamFactory.createStream(signature);
                }
            }
    }

    public func getHashAlgorithm(): Int64 {
    return hashAlgorithm
    }

    public func getKeyAlgorithm(): Int64 {
    return keyAlgorithm
    }

    public func getKeyID(): Int64 {
    return publicKey.getKeyID()
    }

    public func verify(expected: Array<Int8>): Bool {
    try                    {
                        // an RSA PGP signature is stored as an MPI, this can occasionally result in a short
                        // signature if there is a leading zero.
                        if (jcaKey instanceof RSAPublicKey)
                        {
                            int modLength = (((RSAPublicKey)jcaKey).getModulus().bitLength() + 7) / 8;
                            if (expected.size < modLength)
                            {
                                byte[] tmp = new byte[modLength];

                                Array::copyOf(expected,  expected.size);

                                return signature.verify(tmp);
                            }
                        }
                        if (isEdDsa)
                        {
                            signature.update(digestCalculator.getDigest());

                            return signature.verify(expected);
                        }
                        return signature.verify(expected);
                    }
    catch (SignatureException e)                    {
                        throw new PGPRuntimeOperationException("unable to verify signature: " + e.getMessage(), e);
                    }
    }

    public func getOutputStream(): OutputStream {
    if (isEdDsa)                    {
                        return digestCalculator.getOutputStream() {
    }
    return OutputStreamFactory.createStream(signature)
    }

}