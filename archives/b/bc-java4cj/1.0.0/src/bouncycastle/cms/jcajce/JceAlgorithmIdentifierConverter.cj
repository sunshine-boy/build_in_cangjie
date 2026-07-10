// JceAlgorithmIdentifierConverter.cj — 自动翻译
// 源: org.bouncycastle.cms.jcajce.JceAlgorithmIdentifierConverter
// 模块: bouncycastle::cms::jcajce

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cms::CMSException
use std::security

class JceAlgorithmIdentifierConverter {

    public func setProvider(provider: Provider): JceAlgorithmIdentifierConverter {
    this.helper = new EnvelopedDataHelper(new ProviderJcaJceExtHelper(provider))
    return this
    }

    public func getAlgorithmParameters(algorithmIdentifier: AlgorithmIdentifier): AlgorithmParameters {
    let parameters: ASN1Encodable = algorithmIdentifier.getParameters()
    if (parameters == null) {
        return null
    }
    try        {
            AlgorithmParameters params = helper.createAlgorithmParameters(algorithmIdentifier.getAlgorithm());

            CMSUtils.loadParameters(params, algorithmIdentifier.getParameters());

            return params;
        }
    catch (NoSuchAlgorithmException e)        {
            throw new CMSException("can't find parameters for algorithm", e);
        }
    catch (NoSuchProviderException e)        {
            throw new CMSException("can't find provider for algorithm", e);
        }
    }

}