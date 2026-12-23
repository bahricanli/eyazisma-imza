# Köprü – portal sözleşmesi

Bu belge, `eyazisma-imza` köprüsünün portalla nasıl konuştuğunu anlatır. Köprünün kodundan (`internal/portal`, `internal/server`) çıkarılmıştır; portal tarafının (PHP) bu sözleşmeye uyması beklenir. Portal tarafını okumadım, bu yüzden portalın fiilen ne yaptığını değil, köprünün ne beklediğini anlatır.

## Genel akış

1. Portal, tek kullanımlık ve kısa ömürlü bir **imza bağlantısı** üretir. Bağlantı tek kimlik bilgisidir.
2. Köprü bağlantıya `GET` isteği atar ve imzalanacak oturum bilgisini alır.
3. Köprü içeriği kullanıcının kartıyla imzalar.
4. Köprü imzayı aynı bağlantıya `POST` eder. Portal kabul ederse bağlantı harcanır.

Köprü portalla yalnız bu iki istek üzerinden konuşur. Başka bir uç nokta çağırmaz.

## Bağlantı

- `https` olmalıdır. Düz `http` yalnız bu bilgisayardaki portal için (`localhost`, `127.0.0.1`) kabul edilir.
- Köprü, kullanıcıya bağlantının kaynağını (şema ve ana makine) gösterir; kullanıcı portala güvenmedikçe imzalanmaz.
- İstekler `Accept: application/json` ve `User-Agent: eyazisma-imza` başlıklarını taşır. Yanıt gövdesi en çok 32 MiB okunur; zaman aşımı 60 saniyedir.

## `GET <bağlantı>` yanıtı

Başarılı yanıt (2xx) JSON olmalıdır:

| Alan | Anlamı |
|---|---|
| `organization` | Kurum adı (kullanıcıya gösterilir) |
| `document_no` | Belge numarası (gösterilir) |
| `subject` | Konu (gösterilir) |
| `step`, `step_label` | Adım kodu ve gösterilen adı |
| `filename` | İmzalanacak dosyanın adı (gösterilir) |
| `content` | İmzalanacak içerik, **base64**. Boşsa `digest` kullanılır |
| `digest` | İçeriğin **SHA-256** özeti, base64, tam 32 bayt. Doluysa imza ayrıktır ve `content` boş olmalıdır |
| `profile` | İstenen imza düzeyi: `BES`, `T`, `XL` ya da `A` (boş: `BES`) |
| `expires_at` | Bağlantının bitiş zamanı (gösterilir) |

Köprü `content` ya da `digest` göndermeyen oturumu reddeder. Özet 32 bayt değilse de reddeder.

## `POST <bağlantı>` isteği

`Content-Type: application/json`, gövde:

```json
{"signature": "<base64 DER>"}
```

Başarılı yanıt (2xx), JSON:

| Alan | Anlamı |
|---|---|
| `message` | Kullanıcıya gösterilen ileti |
| `complete` | Paket tamamlandıysa `true` |

İmza, bağlantı kabul edildiğinde harcanır; aynı bağlantı yeniden kullanılamaz.

## Hata yanıtları

Durum kodu 300 ve üstüyse köprü gövdede `{"message": "..."}` arar ve bu iletiyi kullanıcıya gösterir. İleti yoksa genel bir hata gösterilir. Gösterilecek iletiyi portalın hazırlaması, Türkçe ve kullanıcıya yönelik olması beklenir.

## İmza içeriği ve düzey

| Durum | Köprünün attığı imza |
|---|---|
| `content` dolu | **Tümleşik CAdES-BES**: içerik imzanın içindedir, `signing-certificate-v2` taşır. SHA-256, RSA PKCS#1 v1.5 (`sha256WithRSAEncryption`) ya da ECDSA |
| `digest` dolu | **Ayrık CAdES-BES**: yalnız özet imzalanır, içerik imzada yoktur. KEP gönderimleri için |

**Düzey (`profile`) kuralları:**

- `BES` ya da boş: BES atılır.
- `T`: **BES atılır.** Köprü zaman damgası almaz; zaman damgasını portalın imzaya eklemesi gerekir (`Cades::zamanDamgasiEkle`). Böylece zaman damgası hesabı imzacının bilgisayarına hiç verilmez.
- `XL`, `A`: köprü imza atmaz ve hata verir (`... düzeyinde imza istiyor; uygulama bu düzeyde imza atamıyor. İmza atılmadı.`). Bu düzeylere PHP kütüphanesi yükseltir; BES ya da T imzayı gönderip sunucuda yükseltmek portalın işidir.
- `digest` (ayrık) kipinde `profile` yok sayılır, her zaman BES atılır.

Köprü, ulaştığı düzeyi yalnız kullanıcıya gösterir; **portala iletmez**. Portal, aldığı imzanın BES olduğunu varsaymalı ya da kendisi denetlemelidir (`Paket::profilDenetle`).

## Portalın yapması gerekenler (özet)

1. Tek kullanımlık, kısa ömürlü, `https` bağlantı üretmek.
2. `GET` yanıtını yukarıdaki alanlarla vermek; `content` ya da `digest`'ten birini doldurmak.
3. `POST` ile gelen imzayı **doğrulamak** (imzacı sertifikası, zincir, iptal) ve doğrulanmadan kabul etmemek.
4. T isteniyorsa zaman damgasını sunucuda eklemek; XL ya da A isteniyorsa sunucuda yükseltmek.
5. Hata durumunda `{"message": "..."}` döndürmek.
