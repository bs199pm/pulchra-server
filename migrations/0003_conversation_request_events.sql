-- Transactional wakeups: only committed discovery changes wake the two devices.
CREATE FUNCTION public.notify_conversation_request() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'UPDATE' AND OLD IS NOT DISTINCT FROM NEW THEN
    RETURN NEW;
  END IF;
  PERFORM pg_notify('pulchra_conversation_request', encode(NEW.sender_device, 'hex'));
  PERFORM pg_notify('pulchra_conversation_request', encode(NEW.recipient_device, 'hex'));
  RETURN NEW;
END;
$$;
CREATE TRIGGER conversation_request_changed
AFTER INSERT OR UPDATE ON public.conversation_requests
FOR EACH ROW EXECUTE FUNCTION public.notify_conversation_request();

-- An addressed membership package completes the recipient's discovery handshake.
CREATE FUNCTION public.notify_conversation_package() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'UPDATE' AND OLD IS NOT DISTINCT FROM NEW THEN
    RETURN NEW;
  END IF;
  IF EXISTS (SELECT 1 FROM public.conversation_requests
             WHERE scope_id = NEW.scope_id AND recipient_device = NEW.device_id AND NOT completed) THEN
    PERFORM pg_notify('pulchra_conversation_request', encode(NEW.device_id, 'hex'));
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER conversation_package_changed
AFTER INSERT OR UPDATE ON public.recipient_packages
FOR EACH ROW EXECUTE FUNCTION public.notify_conversation_package();
