// AsymmetricAlgorithmProvider.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.util.AsymmetricAlgorithmProvider
// 模块: bouncycastle::jcajce::provider::util

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use std::collection

class AsymmetricAlgorithmProvider {

    public func addSignatureAlgorithm(provider: ConfigurableProvider, algorithm: String, className: String, oid: ASN1ObjectIdentifier) {
    provider.addAlgorithm("Signature." + algorithm, className)
    if (oid != null)        {
            registerSignatureOid(provider, oid, algorithm) {
    }
    }

    public func addSignatureAlias(provider: ConfigurableProvider, algorithm: String, oid: ASN1ObjectIdentifier) {
    registerSignatureOid(provider, oid, algorithm)
    }

    public func addKeyPairGeneratorAlgorithm(provider: ConfigurableProvider, algorithm: String, className: String, oid: ASN1ObjectIdentifier) {
    provider.addAlgorithm("KeyPairGenerator." + algorithm, className)
    if (oid != null)        {
            registerKeyPairGeneratorOid(provider, oid, algorithm) {
    }
    }

    public func addKeyFactoryAlgorithm(provider: ConfigurableProvider, algorithm: String, className: String, oid: ASN1ObjectIdentifier, keyInfoConverter: AsymmetricKeyInfoConverter) {
    provider.addAlgorithm("KeyFactory." + algorithm, className)
    if (oid != null)        {
            registerKeyFactoryOid(provider, oid, algorithm, keyInfoConverter) {
    }
    }

    public func addKeyGeneratorAlgorithm(provider: ConfigurableProvider, algorithm: String, className: String, oid: ASN1ObjectIdentifier) {
    provider.addAlgorithm("KeyGenerator." + algorithm, className)
    if (oid != null)        {
            provider.addAlgorithm("Alg.Alias.KeyGenerator." + oid, algorithm);
            provider.addAlgorithm("Alg.Alias.KeyGenerator.OID." + oid, algorithm) {
    }
    }

    public func addCipherAlgorithm(provider: ConfigurableProvider, algorithm: String, className: String, oid: ASN1ObjectIdentifier) {
    provider.addAlgorithm("Cipher." + algorithm, className)
    if (oid != null)        {
            provider.addAlgorithm("Alg.Alias.Cipher." + oid, algorithm);
            provider.addAlgorithm("Alg.Alias.Cipher.OID." + oid, algorithm) {
    }
    }

    public func addKEMAlgorithm(provider: ConfigurableProvider, algorithm: String, className: String, oid: ASN1ObjectIdentifier) {
    provider.addAlgorithm("KEM." + algorithm, className)
    if (oid != null)        {
            provider.addAlgorithm("Alg.Alias.KEM." + oid, algorithm);
            provider.addAlgorithm("Alg.Alias.KEM.OID." + oid, algorithm) {
    }
    }

    public func registerKeyFactoryOid(provider: ConfigurableProvider, oid: ASN1ObjectIdentifier, name: String, keyFactory: AsymmetricKeyInfoConverter) {
    provider.addAlgorithm("Alg.Alias.KeyFactory." + oid, name)
    provider.addAlgorithm("Alg.Alias.KeyFactory.OID." + oid, name)
    provider.addKeyInfoConverter(oid, keyFactory)
    }

    public func registerKeyPairGeneratorOid(provider: ConfigurableProvider, oid: ASN1ObjectIdentifier, name: String) {
    provider.addAlgorithm("Alg.Alias.KeyPairGenerator." + oid, name)
    provider.addAlgorithm("Alg.Alias.KeyPairGenerator.OID." + oid, name)
    }

    public func registerOid(provider: ConfigurableProvider, oid: ASN1ObjectIdentifier, name: String, keyFactory: AsymmetricKeyInfoConverter) {
    registerKeyFactoryOid(provider, oid, name, keyFactory)
    registerKeyPairGeneratorOid(provider, oid, name)
    }

    public func registerOidAlgorithmParameters(provider: ConfigurableProvider, oid: ASN1ObjectIdentifier, name: String) {
    provider.addAlgorithm("Alg.Alias.AlgorithmParameters." + oid, name)
    }

    public func registerOidAlgorithmParameterGenerator(provider: ConfigurableProvider, oid: ASN1ObjectIdentifier, name: String) {
    provider.addAlgorithm("Alg.Alias.AlgorithmParameterGenerator." + oid, name)
    provider.addAlgorithm("Alg.Alias.AlgorithmParameters." + oid, name)
    }

    public func registerSignatureOid(provider: ConfigurableProvider, oid: ASN1ObjectIdentifier, name: String) {
    provider.addAlgorithm("Alg.Alias.Signature." + oid, name)
    provider.addAlgorithm("Alg.Alias.Signature.OID." + oid, name)
    }

}