// JcaPGPContentSignerBuilder.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.jcajce.JcaPGPContentSignerBuilder
// 模块: bouncycastle::openpgp::operator::jcajce

use bouncycastle::bcpg::PublicKeyAlgorithmTags
use bouncycastle::jcajce::io::OutputStreamFactory
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPPrivateKey
use bouncycastle::openpgp::PGPRuntimeOperationException
use bouncycastle::openpgp::operator::PGPContentSigner
use bouncycastle::openpgp::operator::PGPContentSignerBuilder
use bouncycastle::openpgp::operator::PGPDigestCalculator
use bouncycastle::util::io::TeeOutputStream
use std::io
use std::security

class JcaPGPContentSignerBuilder {

    public func setSecureRandom(random: SecureRandom): JcaPGPContentSignerBuilder {
    this.random = random
    return this
    }

    public func setProvider(provider: Provider): JcaPGPContentSignerBuilder {
    this.helper = new OperatorHelper(new ProviderJcaJceHelper(provider))
    keyConverter.setProvider(provider)
    digestCalculatorProviderBuilder.setProvider(provider)
    return this
    }

    public func setDigestProvider(provider: Provider): JcaPGPContentSignerBuilder {
    digestCalculatorProviderBuilder.setProvider(provider)
    return this
    }

    public func build(signatureType: final int, privateKey: PGPPrivateKey): PGPContentSigner {
    if (privateKey instanceof JcaPGPPrivateKey)        {
            return build(signatureType, privateKey.getKeyID(), ((JcaPGPPrivateKey)privateKey).getPrivateKey()) {
    }
    else        {
            return build(signatureType, privateKey.getKeyID(), keyConverter.getPrivateKey(privateKey));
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
    return keyID
    }

    public func getOutputStream(): OutputStream {
    if (isEdDsa)                {
                    return new TeeOutputStream(edDigestCalculator.getOutputStream(), digestCalculator.getOutputStream()) {
    }
    return new TeeOutputStream(OutputStreamFactory.createStream(signature), digestCalculator.getOutputStream())
    }

    public func getSignature(): Array<Int8> {
    try                {
                    if (isEdDsa)
                    {
                        signature.update(edDigestCalculator.getDigest());
                    }
                    return signature.sign();
                }
    catch (SignatureException e)                {
                    throw new PGPRuntimeOperationException("Unable to create signature: " + e.getMessage(), e);
                }
    }

    public func getDigest(): Array<Int8> {
    return digestCalculator.getDigest()
    }

}