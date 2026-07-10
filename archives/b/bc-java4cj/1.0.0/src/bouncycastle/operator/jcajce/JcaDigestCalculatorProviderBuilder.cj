// JcaDigestCalculatorProviderBuilder.cj — 自动翻译
// 源: org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder
// 模块: bouncycastle::operator::jcajce

use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::operator::DigestCalculator
use bouncycastle::operator::DigestCalculatorProvider
use bouncycastle::operator::OperatorCreationException
use std::io
use std::security

class JcaDigestCalculatorProviderBuilder {

    public func setHelper(helper: JcaJceHelper): JcaDigestCalculatorProviderBuilder {
    this.helper = new OperatorHelper(helper)
    return this
    }

    public func setProvider(provider: Provider): JcaDigestCalculatorProviderBuilder {
    this.helper = new OperatorHelper(new ProviderJcaJceHelper(provider))
    return this
    }

    public func build(): DigestCalculatorProvider {
    return new DigestCalculatorProvider()        {
            public DigestCalculator get(final AlgorithmIdentifier algorithm)
                throws OperatorCreationException
            {
                final DigestOutputStream stream;

                try
                {
                    MessageDigest dig = helper.createDigest(algorithm);

                    stream = new DigestOutputStream(dig);
                }
                catch (GeneralSecurityException e)
                {
                    throw new OperatorCreationException("exception on setup: " + e, e);
                }

                return new DigestCalculator()
                {
                    public AlgorithmIdentifier getAlgorithmIdentifier()
                    {
                        return algorithm;
                    }

                    public OutputStream getOutputStream()
                    {
                        return stream;
                    }

                    public byte[] getDigest()
                    {
                        return stream.getDigest();
                    }
                };
            }
        }
    }

    public func get(algorithm: final AlgorithmIdentifier): DigestCalculator {
    final DigestOutputStream stream
    try                {
                    MessageDigest dig = helper.createDigest(algorithm);

                    stream = new DigestOutputStream(dig);
                }
    catch (GeneralSecurityException e)                {
                    throw new OperatorCreationException("exception on setup: " + e, e);
                }
    return new DigestCalculator()                {
                    public AlgorithmIdentifier getAlgorithmIdentifier()
                    {
                        return algorithm;
                    }

                    public OutputStream getOutputStream()
                    {
                        return stream;
                    }

                    public byte[] getDigest()
                    {
                        return stream.getDigest();
                    }
                }
    }

    public func getAlgorithmIdentifier(): AlgorithmIdentifier {
    return algorithm
    }

    public func getOutputStream(): OutputStream {
    return stream
    }

    public func getDigest(): Array<Int8> {
    return stream.getDigest()
    }

    public func write(bytes: Array<Int8>, off: Int64, len: Int64) {
    dig.update(bytes, off, len)
    }

}