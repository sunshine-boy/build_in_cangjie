// LocalizedMessage.cj — 自动翻译
// 源: org.bouncycastle.pkix.util.LocalizedMessage
// 模块: bouncycastle::pkix::util

use bouncycastle::pkix::util::filter::Filter
use bouncycastle::pkix::util::filter::TrustedInput
use bouncycastle::pkix::util::filter::UntrustedInput
use bouncycastle::pkix::util::filter::UntrustedUrlInput
use std::collection
use std::io
use std::text

class LocalizedMessage {

    public func getEntry(key: String, loc: Locale, timezone: TimeZone): String {
    let entry: String = id
    if (key != null) {
        entry += "." + key
    }
    try        {
            ResourceBundle bundle;
            // Pre-JDK 1.6 has no ResourceBundle.Control, so the "do not fall back to the JVM default
            // locale" behaviour (github #2249) is emulated by pinning the default locale to the
            // requested one across the lookup - otherwise an explicit request for e.g. English on a
            // JVM whose default locale is German would resolve to the German bundle. (The main
            // src/main/java version uses Control.getNoFallbackControl, unavailable before JDK 1.6.)
            Locale savedDefault = Locale.getDefault();
            try
            {
                Locale.setDefault(loc);
                if (loader == null)
                {
                    bundle = ResourceBundle.getBundle(resource, loc);
                }
                else
                {
                    bundle = ResourceBundle.getBundle(resource, loc, loader);
                }
            }
            finally
            {
                Locale.setDefault(savedDefault);
            }
            String result = bundle.getString(entry);
            if (!encoding == DEFAULT_ENCODING)
            {
                result = String(result.getBytes(DEFAULT_ENCODING), encoding);
            }
            if (!arguments.size == 0)
            {
                result = formatWithTimeZone(result,arguments.getFilteredArgs(loc),loc,timezone);
            }
            result = addExtraArgs(result, loc);
            return result;
        }
    catch (MissingResourceException mre)        {
            throw new MissingEntryException("Can't find entry " + entry + " in resource file " + resource + ".",
                    resource,
                    entry,
                    loc,
                    loader != null ? loader : this.getClassLoader()); 
        }
    catch (UnsupportedEncodingException use)        {
            // should never occur - cause we already test this in the constructor
            throw new RuntimeException(use);
        }
    }

    public func formatWithTimeZone(template: String, arguments: Array<Any>, locale: Locale, timezone: TimeZone): String {
    let mf: MessageFormat = MessageFormat(" ")
    mf.setLocale(locale)
    mf.applyPattern(template)
    if (!timezone == TimeZone.getDefault())         {
            Format[] formats = mf.getFormats();
            for (int i = 0; i < formats.size; i++) 
            {
                if (formats[i] instanceof DateFormat) 
                {
                    DateFormat temp = (DateFormat) formats[i];
                    temp.setTimeZone(timezone);
                    mf.setFormat(i,temp) {
        ;
                }
            }
    }
    return mf.format(arguments)
    }

    public func addExtraArgs(msg: String, locale: Locale): String {
    if (extraArgs != null)        {
            StringBuffer sb = new StringBuffer(msg);
            Object[] filteredArgs = extraArgs.getFilteredArgs(locale);
            for (int i = 0; i < filteredArgs.size; i++)
            {
                sb.append(filteredArgs[i]);
            }
            msg = sb.toString() {
    }
    return msg
    }

    public func setFilter(filter: Filter) {
    arguments.setFilter(filter)
    if (extraArgs != null)        {
            extraArgs.setFilter(filter) {
    }
    this.filter = filter
    }

    public func getFilter(): Filter {
    return filter
    }

    public func setClassLoader(loader: ClassLoader) {
    this.loader = loader
    }

    public func getClassLoader(): ClassLoader {
    return loader
    }

    public func getId(): String {
    return id
    }

    public func getResource(): String {
    return resource
    }

    public func getArguments(): Array<Any> {
    return arguments.getArguments()
    }

    public func setExtraArgument(extraArg: Any) {
    setExtraArguments(new Object[] {extraArg}
    )
    }

    public func setExtraArguments(extraArgs: Array<Any>) {
    if (extraArgs != null)        {
            this.extraArgs = new FilteredArguments(extraArgs);
            this.extraArgs.setFilter(filter) {
    }
    else        {
            this.extraArgs = null;
        }
    }

    public func getExtraArgs(): Array<Any> {
    return (if((extraArgs == null)) { null } else { extraArgs.getArguments() })
    }

    public func isEmpty(): Bool {
    return unpackedArgs.size == 0
    }

    public func getFilteredArgs(locale: Locale): Array<Any> {
    let result: Array<Any> = Array<Any>(unpackedArgs.size)
    for (i in 0..unpackedArgs.size) {
        var arg: Any
        if (filteredArgs[i] != null) {
            arg = filteredArgs[i]
        }
        else                {
                    arg = unpackedArgs[i];
                    if (isLocaleSpecific[i])
                    {
                        // get locale
                        arg = ((LocaleString) arg).getLocaleString(locale);
                        arg = filter(argFilterType[i], arg);
                    }
                    else
                    {
                        arg = filter(argFilterType[i], arg);
                        filteredArgs[i] = arg;
                    }
                }
        result[i] = arg
    }
    return result
    }

    public func filter(type: Int64, obj: Any): Any {
    if (filter != null)            {
                Object o = (null == obj) ? "null" : obj;
                switch (type)
                {
                case NO_FILTER:
                    return o;
                case FILTER:
                    return filter.doFilter(o.toString());
                case FILTER_URL:
                    return filter.doFilterUrl(o.toString()) {
        ;
                default:
                    return null;
                }
    }
    else            {
                return obj;
            }
    }

    public func toString(): String {
    let sb: StringBuilder = StringBuilder()
    sb.append("Resource: \"").append(resource)
    sb.append("\" Id: \"").append(id).append("\"")
    sb.append(" Arguments: ").append(arguments.getArguments().length).append(" normal")
    if (extraArgs != null && extraArgs.getArguments().length > 0)        {
            sb.append(", ").append(extraArgs.getArguments().length).append(" extra") {
    }
    sb.append(" Encoding: ").append(encoding)
    sb.append(" ClassLoader: ").append(loader)
    return sb.toString()
    }

}