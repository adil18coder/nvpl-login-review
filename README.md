# nvpl-login-review
LOGIN SECURITY REVIEW — TƏHLÜKƏSİZLİK ANALİZİ HESABATI
• Proqram: NV ProjectLab (NV Studio Agency) — Qəbul Tapşırığı (NVPL-CY-01)
• Müəllif: Adil Vəliyev
• Tarix: 10 Dekabr 2026
• Test Mühiti: Lokal sınaq tətbiqi ([http://127.0.0.1:5000](http://127.0.0.1:5000), Python Flask + SQLite, Kali Linux)
1. Etik Qayda və Mühit Haqqında Qeyd
Bu analiz yalnız öz lokal mühitimdə qurulmuş sınaq tətbiqi üzərində aparılıb. Heç biri icazəsiz xarici və ya real sistemdə test edilməyib. Məqsəd zəiflikləri aşkarlamaq, risklərini qiymətləndirmək və düzəliş yollarını göstərməkdir.
• FINDING #01 — SQL Injection (Login Formu)
• Yer: POST /login — username və password parametrləri
• Risk Səviyyəsi: Critical (CVSS v3.1: 9.8)
• OWASP Top 10: A03:2021 — Injection
• İstifadəçidən gələn username və password dəyərləri heç bir filtrləmə və ya parametrləşdirmə olmadan birbaşa SQL sorğusunun içinə birləşdirilir. Nəticədə hücumçu SQL sintaksisini dəyişərək autentifikasiya yoxlamasını yan keçə bilir.
• Sübut:
<img width="900" height="53" alt="image" src="https://github.com/user-attachments/assets/94df1ec7-22a4-42d7-af31-710699e050f0" />
<img width="900" height="598" alt="image" src="https://github.com/user-attachments/assets/6da31c1a-e9c7-4ee7-9ee9-eb050e6eda9e" />
<img width="900" height="514" alt="image" src="https://github.com/user-attachments/assets/fcc8f5f3-568f-47b7-a466-693c4f0580fb" />

• Giriş formasına username = admin' -- və ixtiyari şifrə daxil edildi.
• Sistem şifrə tələb etmədən Super Admin səlahiyyəti ilə /dashboard panelinə giriş verdi.
• Təsir: İcazəsiz şəxslərin Super Admin hesabına daxil olması, daxili paneldəki məlumatlara (admin@novapay.io, balans məlumatları) çıxış əldə etməsi və verilənlər bazasına təsir göstərməsi.
• Həll Yolu: SQL sorğusunu f-string ilə qurmaq əvəzinə Parameterized Query (Prepared Statement) istifadə etmək lazımdır
Düzəldilmiş kod:
query = "SELECT id, username, email, role, balance FROM users WHERE username = ? AND password = ?"
cur.execute(query, (username, password))

FINDING #02 — Plaintext / Hash-siz Şifrə Saxlama
• Yer: /tmp/nvpl_vulnerable.db — users cədvəli (password sütunu)
• Risk Səviyyəsi: High
• OWASP Top 10: A02:2021 — Cryptographic Failures
• Təsvir: İstifadəçi şifrələri təhlükəsiz kriptoqrafik hash alqoritmi (bcrypt, Argon2 və s.) ilə hash-lənmədən birbaşa açıq mətn kimi verilənlər bazasında saxlanılır.
• Sübut:
<img width="900" height="168" alt="image" src="https://github.com/user-attachments/assets/56853f86-b32d-421a-9618-c4ab57a4588f" />

o Lokal SQLite verilənlər bazasındakı users cədvəli sorğulandıqda hesabların şifrələrinin açıq şəkildə (AdminSecret123!, AlicePass2026, qwerty123) göründüyü müəyyən edildi.
• Təsir: Verilənlər bazası sızması (SQL injection, backup sızması və ya daxili çıxış) baş verdikdə hücumçu bütün istifadəçilərin şifrələrini dərhal oxuya bilər və başqa sistemlərdə təkrar istifadə olunan şifrələrlə əlavə hesabları ələ keçirə bilər.
• Həll Yolu: Şifrələri heç vaxt açıq mətndə saxlamayın; qeydiyyat/yaratma zamanı bcrypt və ya Argon2 ilə hash-ləyin və yoxlama zamanı bcrypt.checkpw() istifadə edin.
Düzəldilmiş yanaşma:
import bcrypt
hashed = bcrypt.hashpw(b"AdminSecret123!", bcrypt.gensalt())
ok = bcrypt.checkpw(password.encode("utf-8"), stored_hash)


• FINDING #03 — Brute-Force Müdafiəsinin Olmaması (Rate Limiting / Lockout Yoxdur)
• Yer: POST /login endpoint-i
• Risk Səviyyəsi: Medium
• OWASP Top 10: A07:2021 — Identification and Authentication Failures
• Təsvir: /login ünvanına göndərilən uğursuz giriş cəhdlərinin sayına və sürətinə heç bir məhdudiyyət (rate limiting, gecikmə və ya anomal cəhdlərin bloklanması) tətbiq edilməyib. Həmçinin istifadəçilərə zəif və ya yayılmış şifrələrdən istifadə etməyə icazə verilir. Nəticədə hücumçu avtomatlaşdırılmış skript və şifrə siyahısı (wordlist) ilə qısa müddətdə giriş cəhdləri edərək hesabı ələ keçirə bilər.
• Sübut:
<img width="900" height="538" alt="image" src="https://github.com/user-attachments/assets/b41c3f2a-fa82-4a27-af29-f5125ae6326e" />

o POST /login endpoint-inə admin istifadəçi adı üçün ardıcıl 15 fərqli şifrə sorğusu göndərildi və heç bir gecikmə və ya bloklanma olmadan HTTP 200 cavabı alındı.
o Wordlist ilə bob hesabı üzərində aparılan avtomatlaşdırılmış yoxlama zamanı zəif şifrə (qwerty123) aşkarlandı və /dashboard yönləndirməsi (302) müşahidə edildi.
• Təsir: İcazəsiz şəxslərin avtomatik şifrə yoxlama yolu ilə istifadəçi və ya inzibatçı hesablarına daxil olması, daxili paneldəki məlumatlara çıxış əldə etməsi.
• Həll Yolu: Giriş endpoint-inə rate limiting (məsələn, Flask-Limiter və ya reverse proxy/WAF səviyyəsində), uğursuz cəhdlər artdıqca tətbiq olunan gecikmə/əlavə doğrulama (CAPTCHA / MFA) və güclü şifrə siyasəti (minimum uzunluq, mürəkkəblik və yayılmış şifrələrin qadağan edilməsi) tətbiq edilməlidir.


• FINDING #04 — Username Enumeration (Məlumat Sızdıran Xəta Mesajları)
• Yer: POST /login endpoint-i
• Risk Səviyyəsi: Low
• OWASP Top 10: A01:2021 — Broken Access Control / A07:2021 — Identification and Authentication Failures
• Təsvir: Giriş zamanı sistemdə olmayan istifadəçi adı ilə mövcud istifadəçi adına səhv şifrə daxil edilməsi hallarında fərqli xəta mesajları qaytarılır. Bu, hücumçuya hansı istifadəçi adlarının (admin, alice, bob və s.) sistemdə qeydiyyatda olduğunu dəqiqləşdirməyə imkan verir.
• Sübut:
<img width="899" height="269" alt="image" src="https://github.com/user-attachments/assets/3f6a5726-fb38-40a2-853e-e0ac31371bbc" />

o nonexistent_user ilə cəhd edildikdə "'nonexistent_user' adlı istifadəçi sistemdə mövcud deyil." mesajı, admin ilə səhv şifrə daxil edildikdə isə "İstifadəçi adı tapıldı, lakin daxil edilən şifrə yanlışdır." mesajı qaytarıldı.
• Təsir: Sistemdəki real hesabların siyahısı toplanaraq sonrakı brute-force və ya phishing hücumları daha hədəfli və effektiv aparılır.
• Həll Yolu: İstifadəçi adı tapılmadıqda və ya şifrə yanlış olduqda eyni, ümumi və məlumat sızdırmayan xəta mesajı qaytarılmalıdır.


(Brute-force sualı)
• Sual: Biri bir hesaba dəqiqədə 1000 şifrə yoxlayırsa, özü də şifrəsini 2 dəfə səhv yazan normal istifadəçini bloklamadan bunu necə dayandırarsınız?
• Mənim yanaşmam:
• İlk baxışda "3 səhvə görə hesabı bağla" ən asan yol kimi görünür, amma praktikada bu pis işləyir. Birincisi, real adam da şifrəsini unudub 2-3 dəfə səhv yaza bilər, onu dərhal bloklamaq adamı bezdirir. İkincisi, hücumçu kiminsə istifadəçi adını bilirsə, qəsdən səhv şifrələr yazıb real istifadəçinin hesabını kilidləyə bilər.
• Ona görə mən işi mərhələli qurardım:
• İlk 1–2 səhvdə heç nə etməzdim: Adam şifrəsini bir-iki dəfə səhv yazıbsa, rahat davam etsin, heç bir gecikmə və ya blok olmasın.
• 3-cü səhvdən sonra yavaş-yavaş gecikmə verərdim: Məsələn, 3-cü səhvdən sonra 2 saniyə, 4-cüdə 5 saniyə, 5-cidə 15 saniyə gözlətsin. Real insan üçün 2-5 saniyə böyük problem deyil, amma dəqiqədə 1000 sorğu atmağa çalışan skript üçün bu, sürəti kəskin öldürür.
• Şübhəli hallarda əlavə yoxlama (CAPTCHA) salardım: Eyni IP-dən və ya eyni hesaba ardıcıl uğursuz cəhdlər çoxalanda birbaşa giriş vermək əvəzinə CAPTCHA çıxarardım.
• Həm IP-yə, həm də hesaba görə limit qoyardım: Tək bir yerə yox, həm eyni IP-dən gələn kütləvi axına, həm də eyni hesaba yönələn sorğulara limit qoyardım ki, hücumçu IP dəyişsə də və ya fərqli hesabları yoxlasa da (password spraying) qarşısı alınsın.
• Düzəldilmiş Versiya və Yekun
• Tapdığım problemləri aradan qaldırmaq üçün tətbiqin təhlükəsiz versiyasını (patched-app/app.py) da yığdım. Əsas dəyişikliklər belə oldu:
• SQL sorğusunu f-string ilə yığmaq yerinə parametrləşdirilmiş sorğuya (?) keçirdim, beləliklə admin' -- tipli girişlər artıq sorğunun məntiqini dəyişmir.
• Şifrələri bazada açıq saxlamaqdansa bcrypt ilə hash-lədim və yoxlayarkən bcrypt.checkpw() istifadə etdim.
• Ardıcıl səhv girişlərdə 3-cü cəhddən sonra gecikmə və limit qoydum ki, avtomat yoxlamalar çətinləşsin.
• Xəta mesajlarını eyniləşdirdim — istifadəçi yoxdursa da, şifrə səhvdirsə də eyni ümumi cavab qayıdır ki, kənar şəxs sistemdə hansı user-lərin olduğunu mesajlardan tuta bilməsin.
• Ümumilikdə bu test mənə göstərdi ki, kiçik bir login formasında belə kiçik səhvlər (açıq şifrə, f-string SQL, fərqli xəta mesajı) birləşəndə bütün sistem üçün ciddi risk yaradır. Ona görə təhlükəsizliyi tək bir yoxlama ilə yox, bir neçə qatda qurmaq lazımdır.

Zəif kod:
<img width="900" height="499" alt="image" src="https://github.com/user-attachments/assets/24dee7e6-dc42-49f6-9009-67ab9c688be9" />
<img width="900" height="497" alt="image" src="https://github.com/user-attachments/assets/68bb3ff5-88ee-4739-ada0-e55d3739f90a" />
<img width="900" height="492" alt="image" src="https://github.com/user-attachments/assets/370fa1be-4e6c-49c8-9458-9a9a9f329eac" />
<img width="900" height="491" alt="image" src="https://github.com/user-attachments/assets/bd88c01d-76af-44c4-b2e3-da14ae8292f9" />
<img width="900" height="359" alt="image" src="https://github.com/user-attachments/assets/a6098bf8-1102-4cc9-a1e0-0e8dcf3a7941" />

Düzəldilmiş kod:
<img width="900" height="479" alt="image" src="https://github.com/user-attachments/assets/c2c79086-26b9-476a-a79e-98ae20d1cb0b" />
<img width="900" height="483" alt="image" src="https://github.com/user-attachments/assets/369735e5-b878-4e15-86f0-db94172b1258" />
<img width="900" height="494" alt="image" src="https://github.com/user-attachments/assets/4d57a4be-9c41-4def-b3de-6996aa52d43c" />
<img width="900" height="495" alt="image" src="https://github.com/user-attachments/assets/b54c50c7-d5f7-4abf-8a48-6544f4a9c8f8" />
<img width="900" height="479" alt="image" src="https://github.com/user-attachments/assets/7cca69e7-faac-4dee-bb7d-1af2456ef944" />
<img width="900" height="318" alt="image" src="https://github.com/user-attachments/assets/4995d02e-5ae2-4a06-b062-79d9fda6f505" />


