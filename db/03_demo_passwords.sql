-- Учебные пароли для демонстрационных аккаунтов: Hogsmeade123!
-- Хэши PBKDF2-HMAC-SHA256, совместимы с main.cpp.
BEGIN;
UPDATE hogsmeade.accounts SET password_hash = 'pbkdf2$120000$486f67736d30303030303030303031$a2b9d1d499aa741432f4a26dbeab4d0b7add24c5e993f759055ec9c550626353' WHERE email = 'admin@hogsshop.example';
UPDATE hogsmeade.accounts SET password_hash = 'pbkdf2$120000$486f67736d30303030303030303032$e989049bf46b2a1b30a00c2fa6df5c5eaa7904cf60600524de3835a77f4c5782' WHERE email = 'operator@hogsshop.example';
UPDATE hogsmeade.accounts SET password_hash = 'pbkdf2$120000$486f67736d30303030303030303033$218d63e19454ff9acc5507c3c1c1580efd85fbab7ec1b6dee5fd67fe66b1ac19' WHERE email = 'ivanov@hogsshop.example';
UPDATE hogsmeade.accounts SET password_hash = 'pbkdf2$120000$486f67736d30303030303030303034$72c6fedbb38228bb12e43d08eda16a43f58c3b2c4186565ba1972cecd4c1dd89' WHERE email = 'petrova@hogsshop.example';
UPDATE hogsmeade.accounts SET password_hash = 'pbkdf2$120000$486f67736d30303030303030303035$e15cd000972a463d2eb0b691bf81bf198101aa7a40eba57d38cd67ff76e6bfe3' WHERE email = 'sidorov@hogsshop.example';
UPDATE hogsmeade.accounts SET password_hash = 'pbkdf2$120000$486f67736d30303030303030303036$b0f5b8fadc18ac13e9649ca0ebbf2b68298288798be83dd70895a55403139c71' WHERE email = 'kuznetsov@hogsshop.example';
COMMIT;
