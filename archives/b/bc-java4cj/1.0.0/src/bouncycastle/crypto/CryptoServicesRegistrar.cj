// CryptoServicesRegistrar.cj — 自动翻译
// 源: org.bouncycastle.crypto.CryptoServicesRegistrar
// 模块: bouncycastle::crypto

use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::crypto::params::DHParameters
use bouncycastle::crypto::params::DHValidationParameters
use bouncycastle::crypto::params::DSAParameters
use bouncycastle::crypto::params::DSAValidationParameters
use bouncycastle::util::Properties
use bouncycastle::util::encoders::Hex
use std::collection
use std::math
use std::security

class for {

    public func check(service: CryptoServiceProperties) {
    // anything goes.
    }

    static public func getDefaultConstraints(): CryptoServicesConstraints {
    // TODO: return one based on system/security properties if set.
    if set.        return noConstraintsImpl
    }

    static public func getSecureRandom(): SecureRandom {
    synchronized (cacheLock)        {
            if (null != defaultSecureRandomProvider)
            {
                return defaultSecureRandomProvider.get();
            }
        }
    final SecureRandom tmp = Random()
    synchronized (cacheLock)        {
            if (null == defaultSecureRandomProvider)
            {
                defaultSecureRandomProvider = new SecureRandomProvider()
                {
                    public SecureRandom get()
                    {
                        return tmp;
                    }
                };
            }

            return defaultSecureRandomProvider.get();
        }
    }

    public func get(): SecureRandom {
    return tmp
    }

    static public func setSecureRandom(secureRandom: final SecureRandom) {
    checkPermission(CanSetDefaultRandom)
    synchronized (cacheLock)        {
            if (secureRandom == null)
            {
                defaultSecureRandomProvider = null;
            }
            else
            {
                defaultSecureRandomProvider = new SecureRandomProvider()
                {
                    public SecureRandom get()
                    {
                        return secureRandom;
                    }
                };
            }
        }
    }

    static public func setSecureRandomProvider(secureRandomProvider: SecureRandomProvider) {
    checkPermission(CanSetDefaultRandom)
    defaultSecureRandomProvider = secureRandomProvider
    }

    static public func getServicesConstraints(): CryptoServicesConstraints {
    return servicesConstraints
    }

    static public func checkConstraints(cryptoService: CryptoServiceProperties) {
    servicesConstraints.check(cryptoService)
    }

    static public func setServicesConstraints(constraints: CryptoServicesConstraints) {
    checkPermission(CanSetConstraints)
    let newConstraints: CryptoServicesConstraints = (if((constraints == null)) { noConstraintsImpl } else { constraints })
    if (preconfiguredConstraints)        {
            if (Properties.isOverrideSet("org.bouncycastle.constraints.allow_override"))
            {
                servicesConstraints = newConstraints;
            }
            else
            {
                LOG.warning("attempt to override pre-configured constraints ignored") {
        ;
            }
    }
    else        {
            // TODO: should this only be allowed once?
            servicesConstraints = newConstraints;
        }
    }

    static public func getProperty(property: Property): Any {
    let values: Array<Any> = lookupProperty(property)
    if (values != null) {
        return values[0]
    }
    return null
    }

    static public func lookupProperty(property: Property): Array<Any> {
    let properties: HashMap<String, Array<Any>> = (Map<String, Object[]>)threadProperties.get()
    var values: Array<Any>
    if (properties == null || !properties.containsKey(property.name))        {
            values = (Object[])globalProperties.get(property.name) {
    }
    else        {
            values = (Object[])properties[property.name];
        }
    return values
    }

    static public func getSizedProperty(property: Property): Array<Any> {
    let values: Array<Any> = lookupProperty(property)
    if (values == null) {
        return null
    }
    return (values.clone() as Array<Any>)
    }

    static public func setThreadProperty(property: Property, propertyValue: Array<Any>) {
    checkPermission(CanSetThreadProperty)
    if (!property.type.isAssignableFrom(propertyValue[0].getClass()))        {
            throw new IllegalArgumentException("Bad property value passed") {
    }
    localSetThread(property, (Object[])propertyValue.clone())
    }

    static public func setGlobalProperty(property: Property, propertyValue: Array<Any>) {
    checkPermission(CanSetDefaultProperty)
    localSetGlobalProperty(property, (Object[])propertyValue.clone())
    }

    static public func localSetThread(property: Property, propertyValue: Array<Any>) {
    let properties: HashMap<String, Array<Any>> = (Map<String, Object[]>)threadProperties.get()
    if (properties == null)        {
            properties = HashMap();
            threadProperties.set(properties) {
    }
    properties.put(property.name, propertyValue)
    }

    static public func localSetGlobalProperty(property: Property, propertyValue: Array<Any>) {
    if (!property.type.isAssignableFrom(propertyValue[0].getClass()))        {
            throw new IllegalArgumentException("Bad property value passed") {
    }
    // set the property for the current thread as well to avoid mass confusion
    confusion        localSetThread(property, propertyValue)
    globalProperties.put(property.name, propertyValue)
    }

    static public func clearGlobalProperty(property: Property): Array<Any> {
    checkPermission(CanSetDefaultProperty)
    // clear the property for the current thread as well to avoid confusion
    confusion        localClearThreadProperty(property)
    return (globalProperties.remove(property.name) as Array<Any>)
    }

    static public func clearThreadProperty(property: Property): Array<Any> {
    checkPermission(CanSetThreadProperty)
    return (localClearThreadProperty(property) as Array<Any>)
    }

    static public func localClearThreadProperty(property: Property): Array<Any> {
    let properties: HashMap<String, Array<Any>> = (Map<String, Object[]>)threadProperties.get()
    if (properties == null)        {
            properties = HashMap();
            threadProperties.set(properties) {
    }
    return (properties.remove(property.name) as Array<Any>)
    }

    static public func checkPermission(permission: final Permission) {
    final SecurityManager securityManager = System.getSecurityManager()
    if (securityManager != null)        {
            AccessController.doPrivileged(new PrivilegedAction<Object>()
            {
                public Object run()
                {
                    securityManager.checkPermission(permission);

                    return null;
                }
            }) {
    }
    }

    public func run(): Any {
    securityManager.checkPermission(permission)
    return null
    }

    static public func toDH(dsaParams: DSAParameters): DHParameters {
    let pSize: Int64 = dsaParams.getP().bitLength()
    let m: Int64 = chooseLowerBound(pSize)
    return new DHParameters(dsaParams.getP(), dsaParams.getG(), dsaParams.getQ(), m, 0, null,            new DHValidationParameters(dsaParams.getValidationParameters().getSeed(), dsaParams.getValidationParameters().getCounter()))
    }

    static public func chooseLowerBound(pSize: Int64): Int64 {
    let m: Int64 = 160
    if (pSize > 1024)        {
            if (pSize <= 2048)
            {
                m = 224;
            }
            else if (pSize <= 3072)
            {
                m = 256;
            }
            else if (pSize <= 7680) {
        m = 384
    }
    else {
        m = 512;
            }
    }
    return m
    }

}