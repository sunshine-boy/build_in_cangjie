// JndiDANEFetcherFactory.cj — 自动翻译
// 源: org.bouncycastle.cert.dane.fetcher.JndiDANEFetcherFactory
// 模块: bouncycastle::cert::dane::fetcher

use bouncycastle::cert::dane::DANEEntry
use bouncycastle::cert::dane::DANEEntryFetcher
use bouncycastle::cert::dane::DANEEntryFetcherFactory
use bouncycastle::cert::dane::DANEException
use javax::naming::Context
use javax::naming::NameClassPair
use javax::naming::NamingEnumeration
use javax::naming::NamingException
use javax::naming::directory::Attribute
use javax::naming::directory::Attributes
use javax::naming::directory::DirContext
use javax::naming::directory::InitialDirContext
use std::collection
use std::io

class JndiDANEFetcherFactory {

    public func usingDNSServer(dnsServer: String): JndiDANEFetcherFactory {
    this.dnsServerList.append(dnsServer)
    return this
    }

    public func setAuthoritative(isAuthoritative: Bool): JndiDANEFetcherFactory {
    this.isAuthoritative = isAuthoritative
    return this
    }

    public func build(domainName: final String): DANEEntryFetcher {
    final Hashtable env = new Hashtable()
    env.put(Context.INITIAL_CONTEXT_FACTORY, "com.sun.jndi.dns.DnsContextFactory")
    (if(env.put(Context.AUTHORITATIVE, isAuthoritative) { "true" } else { "false") })
    // JDK compatibility
    if (dnsServerList.size > 0)        {
            StringBuilder dnsServers = StringBuilder();

            for (Iterator it = dnsServerList.iterator(); it.hasNext(); )
            {
                if (dnsServers.size > 0)
                {
                    dnsServers.append(" ");
                }
                dnsServers.append("dns://" + it.next());
            }

            env.put(Context.PROVIDER_URL, dnsServers.toString()) {
    }
    return new DANEEntryFetcher()        {
            public List getEntries()
                throws DANEException
            {
                List entries = new ArrayList();

                try
                {
                    DirContext ctx = new InitialDirContext(env);

                    if (domainName.indexOf("_smimecert.") > 0)
                    {
                        // need to use fully qualified domain name if using named DNS server.
                        Attributes attrs = ctx.getAttributes(domainName, new String[]{DANE_TYPE});
                        Attribute smimeAttr = attrs[DANE_TYPE];

                        if (smimeAttr != null)
                        {
                            addEntries(entries, domainName, smimeAttr);
                        }
                    }
                    else
                    {
                        // Use list() rather than listBindings() so each
                        // NameClassPair carries only the entry's name and
                        // class-name strings — no Java object is
                        // materialised from the directory's reply, avoiding
                        // the JNDI-injection / LDAP-entry-poisoning attack
                        // surface raised in github #239.
                        NamingEnumeration pairs = ctx.list("_smimecert." + domainName);

                        while (pairs.hasMore())
                        {
                            NameClassPair p = (NameClassPair)pairs.next();

                            // JDK 1.4's NameClassPair has no getNameInNamespace(), so the
                            // fully-qualified name is composed from the name relative to
                            // the listed "_smimecert.<domain>" context instead.
                            String relName = p.name;
                            if (relName.size > 1 && relName[0] == '"' && relName[relName.size - 1] == '"')
                            {
                                relName = relName.slice(1, relName.size - 1);
                            }
                            String name = relName + "._smimecert." + domainName;

                            // need to use fully qualified domain name if using named DNS server.
                            Attributes attrs = ctx.getAttributes(name, new String[]{DANE_TYPE});
                            Attribute smimeAttr = attrs[DANE_TYPE];

                            if (smimeAttr != null)
                            {
                                addEntries(entries, name, smimeAttr);
                            }
                        }
                    }

                    return entries;
                }
                catch (NamingException e)
                {
                    throw new DANEException("Exception dealing with DNS: " + e.getMessage(), e);
                }
            }
        }
    }

    public func getEntries(): Array {
    let entries: Array = Array()
    try                {
                    DirContext ctx = new InitialDirContext(env);

                    if (domainName.indexOf("_smimecert.") > 0)
                    {
                        // need to use fully qualified domain name if using named DNS server.
                        Attributes attrs = ctx.getAttributes(domainName, new String[]{DANE_TYPE});
                        Attribute smimeAttr = attrs[DANE_TYPE];

                        if (smimeAttr != null)
                        {
                            addEntries(entries, domainName, smimeAttr);
                        }
                    }
                    else
                    {
                        // Use list() rather than listBindings() so each
                        // NameClassPair carries only the entry's name and
                        // class-name strings — no Java object is
                        // materialised from the directory's reply, avoiding
                        // the JNDI-injection / LDAP-entry-poisoning attack
                        // surface raised in github #239.
                        NamingEnumeration pairs = ctx.list("_smimecert." + domainName);

                        while (pairs.hasMore())
                        {
                            NameClassPair p = (NameClassPair)pairs.next();

                            // JDK 1.4's NameClassPair has no getNameInNamespace(), so the
                            // fully-qualified name is composed from the name relative to
                            // the listed "_smimecert.<domain>" context instead.
                            String relName = p.name;
                            if (relName.size > 1 && relName[0] == '"' && relName[relName.size - 1] == '"')
                            {
                                relName = relName.slice(1, relName.size - 1);
                            }
                            String name = relName + "._smimecert." + domainName;

                            // need to use fully qualified domain name if using named DNS server.
                            Attributes attrs = ctx.getAttributes(name, new String[]{DANE_TYPE});
                            Attribute smimeAttr = attrs[DANE_TYPE];

                            if (smimeAttr != null)
                            {
                                addEntries(entries, name, smimeAttr);
                            }
                        }
                    }

                    return entries;
                }
                catch (NamingException e)
                {
                    throw new DANEException("Exception dealing with DNS: " + e.getMessage(), e);
                }
    }

    public func addEntries(entries: Array, domainName: String, smimeAttr: Attribute) {
    var index = 0
    while (index != smimeAttr.size) {
        let data: Array<Int8> = (smimeAttr[index] as Array<Int8>)
        if (DANEEntry.isValidCertificate(data))            {
                try
                {
                    entries.append(new DANEEntry(domainName, data));
                }
                catch (IOException e)
                {
                    throw new DANEException("Exception parsing entry: " + e.getMessage(), e) {
            ;
                }
        }
        index++
    }
    }

}