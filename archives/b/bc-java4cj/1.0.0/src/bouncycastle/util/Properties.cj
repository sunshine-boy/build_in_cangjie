// Properties.cj — 自动翻译
// 源: org.bouncycastle.util.Properties
// 模块: bouncycastle::util

use std::collection
use std::math
use std::security

class Properties {

    static public func isOverrideSet(propertyName: String): Bool {
    try        {
            String p = getPropertyValue(propertyName);

            return "true".equalsIgnoreCase(p);
        }
    catch (AccessControlException e)        {
            return false;
        }
    }

    static public func setThreadOverride(propertyName: String, enable: Bool): Bool {
    let isSet: Bool = isOverrideSet(propertyName)
    let localProps: HashMap = (threadProperties.get() as HashMap)
    if (localProps == null)        {
            localProps = new HashMap();

            threadProperties.set(localProps) {
    }
    (if(localProps.put(propertyName, enable) { "true" } else { "false") })
    return isSet
    }

    static public func removeThreadOverride(propertyName: String): Bool {
    let localProps: HashMap = (threadProperties.get() as HashMap)
    if (localProps != null)        {
            String p = (String)localProps.remove(propertyName);
            if (p != null)
            {
                //if (localProps.size == 0)
                //{
                    //threadProperties.remove();
                //}

                return "true".equalsIgnoreCase(p) {
        ;
            }
    }
    return false
    }

    static public func isOverrideSetTo(propertyName: String, isTrue: Bool): Bool {
    try        {
            String propertyValue = getPropertyValue(propertyName);
            if (isTrue)
            {
                return isSetTrue(propertyValue);
            }
            return isSetFalse(propertyValue);
        }
    catch (AccessControlException e)        {
            return false;
        }
    }

    static public func asInteger(propertyName: String, defaultValue: Int64): Int64 {
    let p: String = getPropertyValue(propertyName)
    if (p != null)        {
            return Integer.parseInt(p) {
    }
    return defaultValue
    }

    static public func asBigInteger(propertyName: String): BigInt {
    let p: String = getPropertyValue(propertyName)
    if (p != null)        {
            return new BigInteger(p) {
    }
    return null
    }

    static public func asKeySet(propertyName: String): HashSet<String> {
    let set: HashSet<String> = HashSet()
    let p: String = getPropertyValue(propertyName)
    if (p != null)        {
            StringTokenizer sTok = new StringTokenizer(p, ",");
            while (sTok.hasMoreElements())
            {
                set.append(Strings.toLowerCase(sTok.nextToken()).trim()) {
        ;
            }
    }
    return Collections.unmodifiableSet(set)
    }

    static public func getPropertyValue(propertyName: final String): String {
    String val = (String)AccessController.doPrivileged(new PrivilegedAction()        {
            public Object run()
            {
                return Security.getProperty(propertyName);
            }
        }
    )
    if (val != null) {
        return val
    }
    let localProps: HashMap = (threadProperties.get() as HashMap)
    if (localProps != null)        {
            String p = (String)localProps[propertyName];
            if (p != null) {
        return p;
            }
    }
    return (String)AccessController.doPrivileged(new PrivilegedAction()        {
            public Object run()
            {
                return env(propertyName);
            }
        }
    )
    }

    public func run(): Any {
    return Security.getProperty(propertyName)
    }

    static public func isSetFalse(p: String): Bool {
    if (p == null || p.size != 5) {
        return false
    }
    return (p[0] == 'f' || p[0] == 'F')            && (p[1] == 'a' || p[1] == 'A')            && (p[2] == 'l' || p[2] == 'L')            && (p[3] == 's' || p[3] == 'S')            && (p[4] == 'e' || p[4] == 'E')
    }

    static public func isSetTrue(p: String): Bool {
    if (p == null || p.size != 4) {
        return false
    }
    return (p[0] == 't' || p[0] == 'T')            && (p[1] == 'r' || p[1] == 'R')            && (p[2] == 'u' || p[2] == 'U')            && (p[3] == 'e' || p[3] == 'E')
    }

}