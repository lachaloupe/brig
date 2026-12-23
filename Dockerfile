# The brig image stands in for the machine brig runs on.
# The Makefile mounts brig in it, so a Go change needs no rebuild of the image.
FROM alpine:3@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
