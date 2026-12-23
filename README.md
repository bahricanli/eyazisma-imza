# eyazisma-imza

Dernek portalının yazışma modülü için **imza köprüsü**: imzacının bilgisayarında çalışır, portalın verdiği özeti akıllı kart ya da token'daki e-imzayla imzalar ve imzayı portala geri gönderir.

> **Durum: deneysel.** Gerçek bir e-imza kartıyla ve resmî bir doğrulayıcıyla henüz denenmedi.

| Ne | Durum |
|---|---|
| CAdES-BES imza (içerik imzanın içinde, `signing-certificate-v2` ile) | Var; OpenSSL ve ikinci bir CMS kütüphanesiyle doğrulanıyor |
| Zaman damgası (CAdES-T, RFC 3161) | **Köprüde yok, bilerek.** Zaman damgasını portal (sunucu) ekler; böylece zaman damgası hesabı imzacının bilgisayarına hiç gitmez. Portal T isterse köprü BES imzayı atar ve ulaştığı düzeyi `BES` olarak bildirir |
| Akıllı kart / token (PKCS#11), RSA ve eliptik eğri | Var; yazılımsal token (SoftHSM) ile sınanıyor, gerçek kartla denenmedi |
| Uzun dönemli imza (CAdES-X Long) ve arşiv imzası (CAdES-A) | **Yok.** e-Yazışma rehberi imzada X Long, mühürde A ister |
| İmza ilkesi (profil) tanımlayıcısı | Yok; sunucu tarafında PHP kütüphanesi yönetir |
| Özet algoritması | Yalnız SHA-256 (e-Yazışma imzalarında kullanılan); SHA-384/512 yok |

Uygulama CAdES-BES atar. Portal T isterse BES atılır, zaman damgasını portal ekler. Portal uzun dönemli imza (XL, A) isterse imza atılmaz ve hata gösterilir.

Köprünün portalla nasıl konuştuğu için [docs/portal-sozlesmesi.md](docs/portal-sozlesmesi.md) dosyasına bakın.

## Nasıl çalışır

1. Portalda yazı sayfasındaki "İmza uygulamasıyla imzala" düğmesi tek kullanımlık, 15 dakika geçerli bir imza bağlantısı üretir ve bu uygulamayı açar.
2. Uygulama bağlantıyla portaldan imzalanacak özeti alır; yazının sayısını ve konusunu gösterir.
3. Uygulama kartları ve imza sertifikalarını PIN kullanmadan listeler. İmzacı kart/sertifikayı seçer, ardından PIN'ini yazar. PIN yalnız seçilen karta gönderilir; kart veya sertifika değişmişse yeniden listeleme gerekir. İmza bu bilgisayarda atılır ve portala gönderilir; bağlantı harcanır.

Sürücü taramaları ayrı süreçlerde ve süre sınırıyla çalışır; bir sağlayıcının sürücüsü takılsa bile uygulama diğer sürücüleri deneyebilir. Kart seçilmeden PIN girişi ve imzalama açılmaz.

Uygulama hiçbir şeyi saklamaz: PIN ve imza bağlantısı yalnız o imza sırasında bellekte durur. Diske yazılan tek şey güvenilen portalların adresleridir.

## Çalıştırma

```bash
eyazisma-imza
```

Uygulama `http://127.0.0.1:51515/` adresinde açılır ve tarayıcıda sayfasını gösterir.

Her seferinde elle başlatmamak için arka plan servisi olarak kaydedilebilir; oturum açılınca kendiliğinden başlar ve portalın imza düğmesi onu hazır bulur:

```bash
eyazisma-imza --install
```

`--uninstall` kaydı kaldırır ve servisi durdurur. Portal, yazı sayfasında uygulamanın çalışıp çalışmadığını `GET /status` ile gösterir; bu uç yalnız sürümü söyler.

### HTTPS

Portal HTTPS ile sunulur; bazı tarayıcılar (Safari) HTTPS sayfanın bu bilgisayardaki düz HTTP adrese istek göndermesine izin vermez. Bunun için uygulama HTTPS ile de dinleyebilir:

```bash
eyazisma-imza --https
```

Bu komut **bu bilgisayara özel** bir sertifika üretir ve sisteme tanıtır (sistem onay isteyebilir); uygulama bundan sonra `https://127.0.0.1:51516/` adresinde de dinler. Sertifika yalnız `127.0.0.1` ve `localhost` için geçerlidir, başka sertifika imzalayamaz ve özel anahtarı bu bilgisayardan çıkmaz. Yazılımla birlikte hazır bir sertifika dağıtılmaz: öyle bir sertifikanın anahtarı herkeste olurdu. `--no-https` sertifikayı sistemden ve bilgisayardan kaldırır. Firefox kendi sertifika deposunu kullanır; orada düz HTTP adres zaten çalışır.

Seçenekler:

| Seçenek | Anlamı |
|---|---|
| `--port 51515` | Dinlenecek port; portal varsayılanı bekler |
| `--no-browser` | Sayfayı kendiliğinden açma |
| `--https` / `--no-https` | Bu bilgisayara özel HTTPS sertifikasını üret ve tanıt / kaldır |
| `--install` / `--uninstall` | Oturum açılışında arka planda başlat / başlatma (macOS: launchd, Linux: masaüstü oturumu, Windows: başlangıç kaydı) |
| `--opensc` | Yalnız OpenSC ile tara ve imzala. `--cards-ui --opensc` ile belge/PIN olmadan kart desteğini kontrol et. OpenSC ayrıca kurulu olmalıdır; her kart desteklenmez. `--pkcs11` ile birlikte kullanılmaz. |
| `--cards-ui` | Belge bağlantısı olmadan kart ve sertifikaları tarayıcıda gösterir; PIN kullanılmaz. Çalışan uygulama varsa `http://127.0.0.1:51515/cards` adresini açın veya `--port 51525` kullanın. |
| `--cards` | Takılı kartları ve PIN'siz görünen sertifikaları listele |
| `--sign <dosya>` | Portal olmadan bir dosyayı imzala (`--out` ile) |
| `--config <dosya>` | Güvenilen portalların tutulduğu dosya |
| `--pkcs11 <dosya>` | Akıllı kart sürücüsünün yolu; verilmezse bilinen yerler denenir (`EYAZISMA_IMZA_PKCS11` ile de verilebilir) |
| `--pfx` | Sınama için sertifikanın dosyadan (PFX) yüklenmesine izin ver |

Kartı portal olmadan denemek için bir dosya doğrudan imzalanabilir; PIN terminalde sorulur:

```bash
eyazisma-imza --sign belge.xml
```

Akıllı kart için sertifika sağlayıcısının sürücüsü (PKCS#11) kurulu olmalıdır. Sürücü ile uygulama aynı işlemci mimarisinde olmalıdır: Apple Silicon Mac'te yalnız Intel sürücüsü varsa uygulamanın Intel derlemesi (Rosetta ile) kullanılır. Kartta birden fazla sertifika varsa belge imzalamaya ayrılmış olan (inkâr edilemezlik) seçilir. PIN yalnız imza sertifikasını taşıyan karta gönderilir.

## Güvenlik

- Yalnız `127.0.0.1` üzerinde dinler; başka bilgisayarlar erişemez.
- Sayfanın çağırdığı API, sayfaya gömülü rastgele bir anahtar ister ve yalnız bu bilgisayara yöneltilmiş, kendi sayfasından gelen istekleri kabul eder. Başka bir web sitesi imza isteği gönderemez.
- İmza bağlantıları `https` olmalıdır ve yalnız kullanıcının açıkça güvendiği portallardan kabul edilir; güvenilmeyen portala istek bile gönderilmez.
- Her imza PIN ile onaylanır.

## Derleme

Go 1.27 ve C derleyicisi gerekir (akıllı kart erişimi yerel kütüphane kullanır); her işletim sistemi kendi üzerinde derlenir.

```bash
git clone https://github.com/bahricanli/eyazisma-imza.git
cd eyazisma-imza
go build ./cmd/eyazisma-imza
go test ./...
```

Kart erişimi testi yazılımsal bir token ister (Debian/Ubuntu: `apt-get install softhsm2 opensc`):

```bash
./scripts/softhsm-test.sh
```

## Yapı

| Paket | İşi |
|---|---|
| `internal/cades` | CAdES-BES imzasını (CMS SignedData) kurar |
| `internal/token` | Kartın sürücüsü üzerinden imza sertifikasını bulur ve kartta imzalatır |
| `internal/engine` | Anahtarı açma ve imzalama arayüzü; köprü yalnız buna bağlıdır |
| `internal/portal` | İmza bağlantısıyla portaldan özeti alır, imzayı geri gönderir |
| `internal/server` | Bu bilgisayardaki sayfa ve onun API'si |

## Lisans

MIT

### Sağlayıcı sürücüsü olmadan OpenSC

Normal mod, sağlayıcı sürücülerinin yanında kurulu OpenSC sürücülerini de otomatik dener.
Yalnız OpenSC ile kart desteğini kontrol etmek için:

```sh
# macOS Apple Silicon
./eyazisma-imza-macos-arm64 --cards-ui --opensc
# Linux
./eyazisma-imza-linux-amd64 --cards-ui --opensc
# Windows PowerShell
.\eyazisma-imza-windows-amd64.exe --cards-ui --opensc
```

Kart ve imza sertifikası listelenirse aynı `--opensc` seçeneğiyle portal üzerinden
imzalamaya devam edilebilir. Kartın PIN kullanmadan listelenmesi, gerçek imzalama
uyumunun henüz sınandığı anlamına gelmez. OpenSC kartı desteklemiyorsa sağlayıcının
uygun sürücüsü gerekir. Uygulama OpenSC'yi kendiliğinden kurmaz.

### Chrome ve Firefox eklentileri

Eklentiler ayrı depolardadır:

- https://github.com/bahricanli/eyazisma-imza-chrome
- https://github.com/bahricanli/eyazisma-imza-firefox

v0.2.9 ile Native Messaging bağlantısı desteklenir. Uygulamayı kalıcı bir
klasöre koyup `--install-browser-host` çalıştırın. Her iki tarayıcı için kullanıcı
kaydı oluşturulur. Chrome mağazasındaki eklentinin gerçek kimliğini
`--chrome-extension-id KIMLIK` ile belirtin; eklenti menüsü doğru komutu gösterir.
Sürücü yolunu sabitlemek için aynı komuta `--pkcs11 /sürücü/yolu` ekleyebilirsiniz.
Uygulamayı taşırsanız kurulumu yeniden yapın.

Eklenti yerel uygulamayı gerektiğinde başlatır ve mevcut imza/kart ekranını açar.
PIN, özel anahtar ve PDF içeriği eklentiye aktarılmaz. Portal güven onayı ve
imza işlemi yerel ekranda devam eder. Herhangi bir HTTPS portalının imza bağlantısı
kabul edilir; her portal ilk kullanımda yerel ekranda onaylanır.
