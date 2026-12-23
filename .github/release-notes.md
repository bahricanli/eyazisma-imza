**Deneysel sürüm.** Gerçek e-imza kartıyla yalnız macOS'ta (AKİS kart, Intel derlemesi) denendi; Windows'ta kart erişimi hiç denenmedi.

## Bu sürümde

- Köprü yalnız **CAdES-BES** imzası atar. Zaman damgasını (T) ve uzun dönemli düzeyleri portal ekler; zaman damgası hesabı artık imzacının bilgisayarına verilmez. Portal T isterse BES atılır ve ulaşılan düzey `BES` olarak bildirilir. XL ve A istenirse imza atılmaz.
- `--sign` için `--tsa` bayrağı kaldırıldı.
- Eklentiler ve portal tarafında değişiklik gerekmez; portal, köprüden gelen BES imzaya zaman damgasını kendisi eklemelidir.

## Hangi dosya

| Sistem | Dosya |
|---|---|
| Windows 64 bit | `eyazisma-imza-windows-amd64.exe` |
| Linux 64 bit | `eyazisma-imza-linux-amd64` |
| macOS, Apple Silicon sürücüsü olan kartlar | `eyazisma-imza-macos-arm64` |
| macOS, yalnız Intel sürücüsü olan kartlar (Rosetta ile) | `eyazisma-imza-macos-intel` |

Kart sürücüsü ile uygulama aynı işlemci mimarisinde olmalıdır. macOS ve Linux'ta dosyayı çalıştırılabilir yapın (`chmod +x <dosya>`). Uygulama kod imzalı değildir; Windows ve macOS ilk açılışta uyarı verir. İndirdiğiniz dosyayı `SHA256SUMS` ile karşılaştırabilirsiniz.

## İlk adımlar

```
eyazisma-imza --cards      # takılı kartı ve sertifikayı gösterir, PIN istemez
eyazisma-imza --install    # oturum açılışında arka planda başlatır
eyazisma-imza --https      # bu bilgisayara özel HTTPS sertifikasını üretir ve tanıtır
```

Ne yaptığı, seçenekleri ve bilinen eksikleri için [README](https://github.com/bahricanli/eyazisma-imza#readme).

## Tarayıcı eklentileri (v0.2.9 ve sonrası)

Chrome ve Firefox eklentilerinin uygulamayı başlatabilmesi için
`--install-browser-host` çalıştırın. Chrome mağaza kimliğini
`--chrome-extension-id KIMLIK` ile belirtin; eklenti menüsündeki kurulum komutunu
kopyalayabilirsiniz. Kullanıcı kaydı her iki tarayıcıya da kurulur. Uygulama
kalıcı bir klasörde durmalıdır. Gerekirse `--pkcs11` ile kart sürücüsünü seçin.

Eklenti depoları:
- https://github.com/bahricanli/eyazisma-imza-chrome
- https://github.com/bahricanli/eyazisma-imza-firefox
