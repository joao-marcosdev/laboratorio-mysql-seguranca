-- BANCO DE DADOS II - Laboratorio MySQL: Seguranca, Hash e Tratamento
-- Alvo: MySQL 8.0/8.4. Execute como administrador em ambiente de laboratorio.
-- Use uma instalacao em que db_seguranca, app_user e auditor_user sejam novos.
-- Este script nao apaga dados e nao deve ser executado inteiro repetidamente.
-- Se ja houver objetos/contas com esses nomes, revise-os antes de continuar.
-- Senhas abaixo sao exemplos publicos exclusivos desta atividade.
-- MD5 atende ao enunciado; nao e apropriado para senhas em producao.
-- Script revisado, mas nao executado em um servidor MySQL neste ambiente.

SET NAMES utf8mb4;
SET SESSION autocommit = 1;

-- ETAPA 1 - Estrutura (REQ-01)
CREATE DATABASE IF NOT EXISTS db_seguranca
    CHARACTER SET utf8mb4 COLLATE utf8mb4_bin;
USE db_seguranca;

CREATE TABLE tb_usuarios (
    id_usuario INT AUTO_INCREMENT PRIMARY KEY,
    nome_completo VARCHAR(100) NOT NULL,
    login_usuario VARCHAR(50) NOT NULL UNIQUE,
    senha_hash VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    cidade VARCHAR(50) NOT NULL,
    uf VARCHAR(2) NOT NULL,
    data_cadastro DATETIME DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE tb_log_acessos (
    id_log INT AUTO_INCREMENT PRIMARY KEY,
    login_tentativa VARCHAR(50),
    status_acesso VARCHAR(20),
    data_acesso DATETIME DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- REQ-02: os triggers garantem a caixa na insercao e na atualizacao.
-- Eles NAO aplicam MD5 novamente: a senha ja chega como hash no INSERT.
DELIMITER //
CREATE TRIGGER trg_usuarios_bi
BEFORE INSERT ON tb_usuarios
FOR EACH ROW
BEGIN
    SET NEW.login_usuario = LOWER(NEW.login_usuario);
    SET NEW.cidade = UPPER(NEW.cidade);
    SET NEW.uf = UPPER(NEW.uf);
END //

CREATE TRIGGER trg_usuarios_bu
BEFORE UPDATE ON tb_usuarios
FOR EACH ROW
BEGIN
    SET NEW.login_usuario = LOWER(NEW.login_usuario);
    SET NEW.cidade = UPPER(NEW.cidade);
    SET NEW.uf = UPPER(NEW.uf);
END //
DELIMITER ;

-- ETAPA 2 - Dados tratados e hash calculado antes da gravacao (REQ-02/03)
INSERT INTO tb_usuarios
    (nome_completo, login_usuario, senha_hash, cidade, uf)
VALUES
    ('Guilherme Mendonça', LOWER('Guilherme.Moraes'),
     MD5('Senha@123'), UPPER('Brasília'), UPPER('df')),
    ('Maria Souza', LOWER('Maria.Souza'),
     MD5('Mudar123'), UPPER('Águas Claras'), UPPER('df'));

-- PRINT 1: usuarios cadastrados e localizacao concatenada.
SELECT id_usuario, nome_completo, login_usuario,
       senha_hash AS hash_armazenado, cidade, uf,
       CONCAT(UPPER(cidade), '/', UPPER(uf)) AS localizacao_formatada,
       data_cadastro
FROM tb_usuarios ORDER BY id_usuario;

-- ETAPA 3 - Autenticacao (REQ-04)
-- O DEFINER e a conta que cria a rotina; deve conservar os privilegios
-- de SELECT em tb_usuarios e INSERT em tb_log_acessos.
-- app_user usa somente EXECUTE, sem acesso direto as tabelas.
DELIMITER //
CREATE PROCEDURE sp_validar_login(
    IN p_login VARCHAR(50),
    IN p_senha_digitada VARCHAR(100)
)
SQL SECURITY DEFINER
MODIFIES SQL DATA
BEGIN
    DECLARE v_count INT DEFAULT 0;
    DECLARE v_login_normalizado VARCHAR(50);

    SET v_login_normalizado = LOWER(p_login);

    SELECT COUNT(*) INTO v_count
    FROM tb_usuarios
    WHERE login_usuario = v_login_normalizado
      AND senha_hash = MD5(p_senha_digitada);

    IF v_count > 0 THEN
        INSERT INTO tb_log_acessos (login_tentativa, status_acesso)
        VALUES (v_login_normalizado, 'SUCESSO');
        SELECT 'SUCESSO: Autenticação realizada com êxito!' AS Resultado;
    ELSE
        INSERT INTO tb_log_acessos (login_tentativa, status_acesso)
        VALUES (v_login_normalizado, 'FALHA');
        SELECT 'ERRO: Usuário ou senha inválidos!' AS Resultado;
    END IF;
END //
DELIMITER ;

-- ETAPA 4 - Menor privilegio (REQ-05)
-- Nomes corrigidos para coincidir com REQ-05: app_user e auditor_user.
-- CREATE USER sem IF NOT EXISTS evita reutilizar silenciosamente uma conta
-- existente com privilegios desconhecidos. Pare se a criacao falhar.
CREATE USER 'app_user'@'localhost' IDENTIFIED BY 'App_Pass_2026!';
GRANT EXECUTE ON PROCEDURE db_seguranca.sp_validar_login
TO 'app_user'@'localhost';

CREATE USER 'auditor_user'@'localhost' IDENTIFIED BY 'Audit_Pass_2026!';
GRANT SELECT ON db_seguranca.tb_log_acessos
TO 'auditor_user'@'localhost';

-- Demonstracao de REVOKE sem conceder permissoes de escrita ao auditor:
-- retira a leitura e a restabelece como unico privilegio final.
REVOKE SELECT ON db_seguranca.tb_log_acessos
FROM 'auditor_user'@'localhost';
GRANT SELECT ON db_seguranca.tb_log_acessos
TO 'auditor_user'@'localhost';

-- PRINT 2: privilegios finais. USAGE significa ausencia de privilegio global.
SHOW GRANTS FOR 'app_user'@'localhost';
SHOW GRANTS FOR 'auditor_user'@'localhost';
-- FLUSH PRIVILEGES nao e necessario apos CREATE USER, GRANT ou REVOKE.

-- ETAPA 5 - Testes obrigatorios de autenticacao
-- PRINT 3: primeira chamada deve retornar SUCESSO.
CALL sp_validar_login('GUILHERME.MORAES', 'Senha@123');
-- PRINT 4: segunda chamada deve retornar ERRO.
CALL sp_validar_login('guilherme.moraes', 'SenhaErrada');
-- PRINT 5: duas linhas novas, SUCESSO e FALHA; login em minusculas.
SELECT * FROM tb_log_acessos ORDER BY id_log;

-- ETAPA 6 - UPPER antes de MD5
-- PRINT 6: hashes distintos, hashes_iguais = 0.
SELECT MD5('Senha@123') AS hash_original,
       MD5(UPPER('Senha@123')) AS hash_apos_upper,
       MD5('Senha@123') = MD5(UPPER('Senha@123')) AS hashes_iguais;

-- Atualizacao real, temporaria e reversivel, como solicitado no desafio.
-- InnoDB permite desfazer esta mudanca. Nao use DDL dentro deste bloco.
START TRANSACTION;
UPDATE tb_usuarios
SET senha_hash = MD5(UPPER('Senha@123'))
WHERE login_usuario = 'guilherme.moraes';

-- PRINT 7: senha original deixa de corresponder; versao maiuscula corresponde.
SELECT login_usuario, senha_hash,
       senha_hash = MD5('Senha@123') AS aceita_senha_original,
       senha_hash = MD5('SENHA@123') AS aceita_senha_maiuscula
FROM tb_usuarios WHERE login_usuario = 'guilherme.moraes';
ROLLBACK;
-- A senha original foi restaurada e os dois logs anteriores foram mantidos.

-- ETAPA 7 - Comprimento fixo do MD5
-- PRINT 8: ambos os comprimentos sao 32 (128 bits / 4 bits por digito hex).
SELECT MD5('A') AS hash_letra,
       CHAR_LENGTH(MD5('A')) AS tamanho_letra,
       MD5('Uma frase completa para o laboratorio') AS hash_frase,
       CHAR_LENGTH(MD5('Uma frase completa para o laboratorio')) AS tamanho_frase;

-- PRINT 9: estado final das duas tabelas, apos todos os testes.
SELECT * FROM tb_usuarios ORDER BY id_usuario;
SELECT * FROM tb_log_acessos ORDER BY id_log;

-- TESTES EXTRAS DE PERMISSOES (execute separadamente, em novas conexoes)
-- Como app_user:
-- CALL db_seguranca.sp_validar_login('GUILHERME.MORAES', 'Senha@123'); -- permitido
-- SELECT * FROM db_seguranca.tb_usuarios; -- acesso negado
-- Como auditor_user:
-- SELECT * FROM db_seguranca.tb_log_acessos; -- permitido
-- SELECT * FROM db_seguranca.tb_usuarios; -- acesso negado
-- CALL db_seguranca.sp_validar_login('x', 'y'); -- acesso negado
-- Se executar o CALL extra permitido, surgira mais uma linha no log.

-- RESPOSTAS DO DESAFIO
-- 1. As chamadas obrigatorias adicionam SUCESSO e FALHA, nessa ordem,
--    ambas para guilherme.moraes, com data/hora geradas pelo servidor.
-- 2. UPPER('Senha@123') resulta em 'SENHA@123': a entrada mudou e o hash
--    deste exemplo tambem muda. Se UPPER nao mudar a entrada, o hash e igual.
-- 3. MD5 produz 128 bits; sua representacao hexadecimal usa 4 bits por
--    caractere, portanto 128/4 = 32 caracteres, qualquer que seja o tamanho
--    da entrada nao nula. Hash nao e criptografia reversivel.
