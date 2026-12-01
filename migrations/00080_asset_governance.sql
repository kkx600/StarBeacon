-- +goose Up
ALTER TABLE inventory_objects DROP CONSTRAINT inventory_objects_kind_check;
ALTER TABLE inventory_objects ADD CONSTRAINT inventory_objects_kind_check
 CHECK(kind IN ('assets','groups','networks','organizations','businesses'));

CREATE INDEX inventory_domain_history ON inventory_history(tenant_id,(data->>'network_domain'),valid_from)
 WHERE kind='assets' AND active;
CREATE INDEX inventory_domain_current ON inventory_objects(tenant_id,(data->>'network_domain'),updated_at)
 WHERE kind='assets' AND active;
CREATE INDEX incidents_active_asset_refs ON incidents USING gin ((record->'spec'->'asset_ids')) WHERE state<>'closed';

-- +goose Down
DROP INDEX incidents_active_asset_refs, inventory_domain_current, inventory_domain_history;
ALTER TABLE inventory_objects DROP CONSTRAINT inventory_objects_kind_check;
ALTER TABLE inventory_objects ADD CONSTRAINT inventory_objects_kind_check CHECK(kind IN ('assets','groups','networks'));
