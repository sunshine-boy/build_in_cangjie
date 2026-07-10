// X509StreamParser.cj — 自动翻译
// 源: org.bouncycastle.x509.X509StreamParser
// 模块: bouncycastle::x509

use bouncycastle::x509::util::StreamParser
use bouncycastle::x509::util::StreamParsingException
use std::collection
use std::io
use std::security

class allows {

    static public func getInstance(type: String): X509StreamParser {
    try        {
            X509Util.Implementation impl = X509Util.getImplementation("X509StreamParser", type);

            return createParser(impl);
        }
    catch (NoSuchAlgorithmException e)        {
            throw new NoSuchParserException(e.getMessage());
        }
    }

    static public func createParser(impl: X509Util.Implementation): X509StreamParser {
    let spi: X509StreamParserSpi = (impl.getEngine() as X509StreamParserSpi)
    return new X509StreamParser(impl.getProvider(), spi)
    }

    public func getProvider(): Provider {
    return _provider
    }

    public func init(stream: InputStream) {
    _spi.engineInit(stream)
    }

    public func read(): Any {
    return _spi.engineRead()
    }

    public func readAll(): Collection {
    return _spi.engineReadAll()
    }

}