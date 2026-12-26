-- The program that opened the last connection of a request.
ALTER TABLE requests ADD COLUMN process text NOT NULL DEFAULT '';
