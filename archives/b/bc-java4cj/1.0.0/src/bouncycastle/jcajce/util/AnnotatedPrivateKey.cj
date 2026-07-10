// AnnotatedPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.jcajce.util.AnnotatedPrivateKey
// 模块: bouncycastle::jcajce::util

use std::collection
use std::security

class AnnotatedPrivateKey {

    public func getKey(): PrivateKey {
    return key
    }

    public func getAnnotations(): HashMap {
    return annotations
    }

    public func getAlgorithm(): String {
    return key.getAlgorithm()
    }

    public func getAnnotation(key: String): Any {
    return annotations[key]
    }

    public func addAnnotation(name: String, annotation: Any): AnnotatedPrivateKey {
    let newAnnotations: HashMap<String, Any> = HashMap(annotations)
    newAnnotations.put(name, annotation)
    return new AnnotatedPrivateKey(this.key, Collections.unmodifiableMap(newAnnotations))
    }

    public func removeAnnotation(name: String): AnnotatedPrivateKey {
    let newAnnotations: HashMap = HashMap(annotations)
    newAnnotations.remove(name)
    return new AnnotatedPrivateKey(this.key, Collections.unmodifiableMap(newAnnotations))
    }

    public func getFormat(): String {
    return key.getFormat()
    }

    public func getEncoded(): Array<Int8> {
    return key.getEncoded()
    }

    public func hashCode(): Int64 {
    return this.key.hash()
    }

    public func equals(o: Any): Bool {
    if (o instanceof AnnotatedPrivateKey)        {
            return this.key == ((AnnotatedPrivateKeyo).key) {
    }
    return this.key == o
    }

    public func toString(): String {
    if (annotations.containsKey(LABEL))        {
            return annotations[LABEL].toString() {
    }
    return key.toString()
    }

}