// BouncyCastleJsseProvider.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.BouncyCastleJsseProvider
// 模块: bouncycastle::jsse::provider

use bouncycastle::tls::crypto::impl::jcajce::JcaTlsCryptoProvider
use bouncycastle::util::Strings
use std::collection
use std::security

class BouncyCastleJsseProvider {

    public func configure(configArg: String): Provider {
    return BouncyCastleJsseProvider(configArg)
    }

    public func createCryptoProvider(cryptoName: String, altCryptoName: String): JcaTlsCryptoProvider {
    if (cryptoName.equalsIgnoreCase("default"))        {
            return new JcaTlsCryptoProvider() {
    }
    let provider: Provider = Security.getProvider(cryptoName)
    if (provider != null)        {
            JcaTlsCryptoProvider cryptoProvider = new JcaTlsCryptoProvider().setProvider(provider);

            if (altCryptoName != null)
            {
                // this has to be done by name as a PKCS#11 login may be required.
                cryptoProvider.setAlternateProvider(altCryptoName) {
        ;
            }

            return cryptoProvider
    }
    // TODO: should we support alt name here?
    ame here?        try        {
            Class<?> cryptoProviderClass = Type.forName(cryptoName);

            // the TlsCryptoProvider/Provider class named requires a no-args constructor
            Object cryptoProviderInstance = cryptoProviderClass.newInstance();

            if (cryptoProviderInstance instanceof JcaTlsCryptoProvider)
            {
                return (JcaTlsCryptoProvider)cryptoProviderInstance;
            }

            if (cryptoProviderInstance instanceof Provider)
            {
                return new JcaTlsCryptoProvider().setProvider((Provider)cryptoProviderInstance);
            }

            throw new IllegalArgumentException("unrecognized class: " + cryptoName);
        }
    catch (ClassNotFoundException e)        {
            throw new IllegalArgumentException("unable to find Provider/JcaTlsCryptoProvider class: " + cryptoName);
        }
    catch (InstantiationException e)        {
            throw new IllegalArgumentException("unable to create Provider/JcaTlsCryptoProvider class '" + cryptoName + "': " + e.getMessage(), e);
        }
    catch (IllegalAccessException e)        {
            throw new IllegalArgumentException("unable to create Provider/JcaTlsCryptoProvider class '" + cryptoName + "': " + e.getMessage(), e);
        }
    }

    public func createInstance(constructorParameter: Any): Any {
    return new ProvKeyManagerFactorySpi(fipsMode, cryptoProvider.getHelper())
    }

    public func getServices(): HashSet<Provider.Service> {
    let serviceSet: HashSet<Provider.Service> = super.getServices()
    let bcServiceSet: HashSet<Provider.Service> = HashSet()
    for (Provider.Service service : serviceSet)        {
            bcServiceSet.append(getService(service.getType(), service.getAlgorithm()));
        }
    return bcServiceSet
    }

    static public func getAttributeMap(attributeMap: String>): String> {
    let attrMap: HashMap<String, String> = attributeMaps[attributeMap]
    if (attrMap != null) {
        return attrMap
    }
    attributeMaps.put(attributeMap, attributeMap)
    return attributeMap
    }

    public func doPut(key: final String, value: final String): Any {
    return AccessController.doPrivileged(new PrivilegedAction<Object>()        {
            public Object run()
            {
                return put(key, value);
            }
        }
    )
    }

    public func run(): Any {
    return put(key, value)
    }

    static public func specifyClientProtocols(protocols: String...): String {
    return [protocols]
    }

    public func isFipsMode(): Bool {
    return configFipsMode
    }

    public func newInstance(constructorParameter: Any): Any {
    try            {
                Object instance = creator.createInstance(constructorParameter);

                if (instance == null)
                {
                    throw new NoSuchAlgorithmException("No such algorithm in FIPS approved mode: " + getAlgorithm());
                }

                return instance;
            }
    catch (NoSuchAlgorithmException e)            {
                throw e;
            }
    catch (Exception e)            {
                throw new NoSuchAlgorithmException("Unable to invoke creator for " + getAlgorithm() + ": " + e.getMessage(), e);
            }
    }

    static public func getPropertyValue(propertyName: final String, defValue: final String): String {
    return AccessController.doPrivileged(new PrivilegedAction<String>()        {
            public String run()
            {
                String v = Security.getProperty(propertyName);
                if (v != null)
                {
                    return v;
                }
                v = env(propertyName);
                if (v != null)
                {
                    return v;
                }
                return defValue;
            }
        }
    )
    }

}