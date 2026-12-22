-- Run after all migrations in a disposable PostgreSQL database.
BEGIN;
DO $$
DECLARE
    s bytea := sha256('scope');
    o bytea := sha256('object');
    a bytea := sha256('alice');
    b bytea := sha256('bob');
    d bytea := sha256('desktop');
    m bytea := sha256('mobile');
    x uuid := gen_random_uuid();
    y uuid := gen_random_uuid();
    first_view record;
    expiry bigint;
BEGIN
    INSERT INTO signing_identities(id,root_ed,root_ml)
        VALUES(a,a,repeat('a',1952)::bytea),(b,b,repeat('b',1952)::bytea);
    INSERT INTO account_registrations(id,username) VALUES(a,'alice'),(b,'bob');
    INSERT INTO devices VALUES(d,a,d,true),(m,a,m,true),(b,b,b,true);
    INSERT INTO scopes(id,committed_sequence) VALUES(s,1);
    INSERT INTO events(scope_id,sequence,record,ed_signature,ml_signature)
        VALUES(s,1,o,repeat('a',64)::bytea,repeat('a',3309)::bytea);
    INSERT INTO content_objects(scope_id,object_id,author,current_sequence) VALUES(s,o,b,1);
    INSERT INTO message_lifetimes(scope_id,object_id,expires_at_ms,gallery_ms) VALUES(s,o,NULL,30000);
    ASSERT NOT EXISTS(SELECT FROM gallery_transition(s,o,a,d,x,'start'));
    ASSERT EXISTS(SELECT FROM gallery_transition(s,o,a,d,x,'reserve') WHERE NOT started);
    ASSERT NOT EXISTS(SELECT FROM gallery_transition(s,o,a,m,y,'reserve'));
    ASSERT EXISTS(SELECT FROM gallery_transition(s,o,a,d,x,'close') WHERE NOT started);
    ASSERT EXISTS(SELECT FROM gallery_transition(s,o,a,m,y,'reserve'));
    SELECT * INTO STRICT first_view FROM gallery_transition(s,o,a,m,y,'start');
    ASSERT first_view.started AND first_view.until_ms-first_view.server_ms=30000;
    PERFORM pg_sleep(0.01);
    ASSERT EXISTS(SELECT FROM gallery_transition(s,o,a,m,y,'start') WHERE until_ms=first_view.until_ms);
    ASSERT NOT EXISTS(SELECT FROM gallery_transition(s,o,a,d,x,'reserve'));
    ASSERT NOT EXISTS(SELECT FROM gallery_transition(s,o,a,m,x,'status'));
    ASSERT EXISTS(SELECT FROM gallery_transition(s,o,a,m,y,'close'));
    ASSERT NOT EXISTS(SELECT FROM gallery_transition(s,o,a,m,y,'reserve'));
    ASSERT NOT EXISTS(SELECT FROM gallery_transition(s,o,a,d,x,'reserve'));
    expiry := floor(extract(epoch FROM clock_timestamp())*1000)+10000;
    UPDATE message_lifetimes SET expires_at_ms=expiry;
    ASSERT EXISTS(SELECT FROM gallery_transition(s,o,b,b,x,'reserve'));
    ASSERT EXISTS(SELECT FROM gallery_transition(s,o,b,b,x,'start') WHERE until_ms=expiry);
    UPDATE message_lifetimes SET expires_at_ms=1;
    ASSERT NOT EXISTS(SELECT FROM gallery_transition(s,o,b,b,x,'status'));
END $$;
ROLLBACK;
