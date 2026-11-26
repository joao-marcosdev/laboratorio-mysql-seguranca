USE db_seguranca;

-- 1. Conferir tabelas e estrutura
SHOW TABLES;

DESCRIBE tb_usuarios;
DESCRIBE tb_log_acessos;

-- 2. Conferir usuários, hashes e localização formatada
SELECT
    id_usuario,
    nome_completo,
    login_usuario,
    senha_hash,
    CHAR_LENGTH(senha_hash) AS tamanho_hash,
    CONCAT(cidade, '/', uf) AS localizacao
FROM tb_usuarios
ORDER BY id_usuario;

-- 3. Conferir a padronização dos dados
-- Resultado esperado: OK nas três verificações.
SELECT
    login_usuario,
    IF(
        BINARY login_usuario = BINARY LOWER(login_usuario),
        'OK', 'FORA DO PADRAO'
    ) AS teste_login,
    IF(
        BINARY cidade = BINARY UPPER(cidade),
        'OK', 'FORA DO PADRAO'
    ) AS teste_cidade,
    IF(
        BINARY uf = BINARY UPPER(uf),
        'OK', 'FORA DO PADRAO'
    ) AS teste_uf
FROM tb_usuarios;

-- 4. Testar autenticação
-- Esperado: SUCESSO.
CALL sp_validar_login('GUILHERME.MORAES', 'Senha@123');

-- Esperado: ERRO de autenticação e registro de FALHA.
CALL sp_validar_login('guilherme.moraes', 'SenhaErrada');

-- 5. Consultar os logs: registros mais recentes primeiro
SELECT *
FROM tb_log_acessos
ORDER BY id_log DESC;

-- 6. Comparar MD5 antes e depois de UPPER
-- Esperado: hashes diferentes e hashes_iguais = 0.
SELECT
    MD5('Senha@123') AS hash_original,
    MD5(UPPER('Senha@123')) AS hash_maiusculo,
    MD5('Senha@123') = MD5(UPPER('Senha@123'))
        AS hashes_iguais;

-- 7. Testar atualização temporária da senha
START TRANSACTION;

UPDATE tb_usuarios
SET senha_hash = MD5(UPPER('Senha@123'))
WHERE login_usuario = 'guilherme.moraes';

-- Esperado: aceita_original = 0 e aceita_maiuscula = 1.
SELECT
    login_usuario,
    senha_hash,
    senha_hash = MD5('Senha@123') AS aceita_original,
    senha_hash = MD5('SENHA@123') AS aceita_maiuscula
FROM tb_usuarios
WHERE login_usuario = 'guilherme.moraes';

-- Desfaz a atualização da senha
ROLLBACK;

-- Esperado: senha_original_restaurada = 1.
SELECT
    login_usuario,
    senha_hash = MD5('Senha@123') AS senha_original_restaurada
FROM tb_usuarios
WHERE login_usuario = 'guilherme.moraes';

-- 8. Conferir comprimento fixo do MD5
-- Esperado: 32 nas duas colunas de tamanho.
SELECT
    MD5('A') AS hash_letra,
    CHAR_LENGTH(MD5('A')) AS tamanho_letra,
    MD5('Uma frase completa') AS hash_frase,
    CHAR_LENGTH(MD5('Uma frase completa')) AS tamanho_frase;

-- 9. Conferir triggers
SHOW TRIGGERS FROM db_seguranca;

-- 10. Conferir permissões das contas
SHOW GRANTS FOR 'app_user'@'localhost';
SHOW GRANTS FOR 'auditor_user'@'localhost';
