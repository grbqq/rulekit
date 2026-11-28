"""RuleKit — Sigma kural doğrulama ve etkinlik ölçüm motoru.

Bir Sigma kuralını gerçek log olaylarına karşı ÇALIŞTIRIR ve ölçer:
yakalama oranı (TPR), yanlış alarm oranı (FPR), F1 ve hangi ATT&CK
tekniklerinin kaçırıldığı.

pySigma yalnızca kuralı PARSE etmek için kullanılır; eşleştirme bu pakette
kendi yazdığımız değerlendirici ile yapılır (SQL backend'e bağımlı değil).
"""

__version__ = "0.1.0"
