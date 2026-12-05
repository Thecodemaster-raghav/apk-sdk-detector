# importing the zipfile
import zipfile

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
# v1 version where i am eading the data of 6 fingerprints at mixranks scale it happens in step 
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

print(detect_sdks(filename))