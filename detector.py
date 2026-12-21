# importing the zipfile
import zipfile
import re

filename = "samples/com.shifenmiao.app_159.apk"
# opening the samples zip
def openfile(filename):
    with zipfile.ZipFile(filename, "r") as myzip:
        zipname = myzip.namelist()
    dex_files = []
    for name in zipname:
        if name.startswith("classes")  and  name.endswith(".dex"):
            dex_files.append(name)
    return dex_files

# opens the APK, reads the bytes
# v1 version where i am reading the data of 6 fingerprints at mixranks scale it happens in step 
FINGERPRINTS = {
    "AndroidX":	b"Landroidx/",
    "Kotlin":	b"Lkotlin/",
    "OkHttp":	b"Lokhttp3/",
    "Retrofit":	b"Lretrofit2/",
    "Gson":	b"Lcom/google/gson/"
}
# what the detector reports = SDKs that are IN the APK AND IN the fingerprint list
def detect_sdks(filename):
    apk_files = openfile(filename)
    sdk_files = set() # using set for deduplication
    with zipfile.ZipFile(filename, "r") as read_bytes:
        for name in apk_files:
            byte_names = read_bytes.read(name)
            for sdk_name, pattern in FINGERPRINTS.items():
                if pattern in byte_names:
                    sdk_files.add(sdk_name)
    return sorted(sdk_files)

# splitting the regex function from discover function
def extract_names(data):
    regex_names = re.findall(rb"L[a-z][a-zA-Z0-9_/$]*;", data)
    return regex_names

# using findall to read bytes 
def discover(filename):
    apk_file_names = openfile(filename)
    resulted_names = []
    with zipfile.ZipFile(filename, "r") as archive:
        for each_name in apk_file_names:
            read_byte_names = archive.read(each_name)
            names_found = extract_names(read_byte_names)
            resulted_names.extend(names_found)
    return resulted_names

# returning the prefix of the names inside the apk
DOMAIN_START = {b"com", b"org", b"io", b"net"}
def prefix_of(name):
    trimmed_name = name[1:-1]
    if not b"/" in trimmed_name:
        label = b"(obfuscated)"
        return label
    else:
        segments = trimmed_name.split(b"/")
        package = segments[:-1]
        if package[0] in DOMAIN_START:
            kept = package[:3]
        else:
            kept = package[:1]
        prefix = b"/".join(kept)
    return prefix

def count_sdk():
    counts = {}
    result = discover(filename)
    for each_class_name in result:
        prefix = prefix_of(each_class_name)
        if prefix not in counts:
            counts[prefix] = 0
        counts[prefix] += 1

def main():
    if __name__ == "__main__":
        print(discover(filename))
        print(count_sdk())
        print(prefix_of(b"Lorg/json/JSONArray;"))
        print(prefix_of(b"Lcom/squareup/okhttp3/Call;"))
        print(prefix_of(b"Landroidx/core/app/NotificationCompat;"))
        print(prefix_of(b"La;"))
        print(extract_names(b"\x00LLcom/foo/Bar;\x00La;"))