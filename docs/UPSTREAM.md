# Работа с upstream

- origin: https://github.com/sashaostankov/ha_keenetic.git
- upstream: https://github.com/akinin/ha_keenetic.git
- База: 0881bad, main. Текущая рабочая ветка: feature/token-auth.

Обновления: `git fetch upstream`, затем изучить `git log --oneline main..upstream/main` и diff. Интегрировать в отдельной ветке, проверять конфликты, CI и регрессию. Не выполнять force push или автоматический merge в рабочую версию. Не отправлять изменения в upstream без согласования.

Сохранять MIT LICENSE и атрибуцию. При заимствовании стороннего кода отдельно проверять лицензию и требования к уведомлениям. Не изменять существующие release workflows до аудита; выпускать релизы по согласованию. Проверить правила Marketplace и совместимость domain перед установкой форка.
