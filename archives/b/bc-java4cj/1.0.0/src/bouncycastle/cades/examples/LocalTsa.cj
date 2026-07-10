// LocalTsa.cj — 自动翻译
// 源: org.bouncycastle.cades.examples.LocalTsa
// 模块: bouncycastle::cades::examples

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cert::jcajce::JcaCertStore
use bouncycastle::cms::jcajce::JcaSignerInfoGeneratorBuilder
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::operator::ContentSigner
use bouncycastle::operator::DigestCalculator
use bouncycastle::operator::bc::BcDigestCalculatorProvider
use bouncycastle::operator::jcajce::JcaContentSignerBuilder
use bouncycastle::operator::jcajce::JcaDigestCalculatorProviderBuilder
use bouncycastle::tsp::TSPAlgorithms
use bouncycastle::tsp::TimeStampRequest
use bouncycastle::tsp::TimeStampRequestGenerator
use bouncycastle::tsp::TimeStampResponse
use bouncycastle::tsp::TimeStampResponseGenerator
use bouncycastle::tsp::TimeStampToken
use bouncycastle::tsp::TimeStampTokenGenerator
use std::collection
use std::math
use std::security

class LocalTsa {

}