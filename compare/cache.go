package compare

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"reflect"
	"slices"
	"strings"
)

// Talos's image cache: blob/sha256-<digest>, and, under manifests/<registry>/<image>/, each
// manifest by its digest and by its tag.
const (
	blobs      = "blob/"
	manifests  = "manifests/"
	byDigest   = "/digest/"
	byTag      = "/reference/"
	digestFile = "sha256-"
)

// cache compares the image caches, and gives the digest of the one image in them: the Talos
// the machine installs. Its digests differ, as the signed programs in it do, so the two are
// followed from the manifest down to each file.
func (c *comparison) cache(a, b map[string][]byte) (string, error) {
	tagA, digest, err := onlyManifest(a)
	if err != nil {
		return "", err
	}
	tagB, _, err := onlyManifest(b)
	if err != nil {
		return "", fmt.Errorf("the built one: %w", err)
	}
	if tagA != tagB {
		return "", fmt.Errorf("its image is %s, and the built one's %s", tagA, tagB)
	}
	used := map[string]bool{}
	if err := c.manifest(a, b, a[tagA], b[tagB], used); err != nil {
		return "", err
	}
	for name := range a {
		if strings.HasPrefix(name, blobs) && !used[name] {
			return "", fmt.Errorf("its image does not use %s", name)
		}
	}
	return "sha256:" + digest, nil
}

// onlyManifest gives where the one manifest of a cache is, by its tag, and its digest. It
// checks that every file of the cache is what its name says.
func onlyManifest(cache map[string][]byte) (string, string, error) {
	var tag, digest string
	for _, name := range slices.Sorted(maps.Keys(cache)) {
		content := cache[name]
		sum := sha256.Sum256(content)
		named := strings.HasSuffix(name, "/"+digestFile+hex.EncodeToString(sum[:]))
		switch {
		case strings.HasPrefix(name, blobs) && named && strings.Count(name, "/") == 1:
		case strings.HasPrefix(name, manifests) && strings.Contains(name, byDigest) && named && digest == "":
			digest = hex.EncodeToString(sum[:])
		case strings.HasPrefix(name, manifests) && strings.Contains(name, byTag) && tag == "":
			tag = name
		default:
			return "", "", fmt.Errorf("%s is not of its one image", name)
		}
	}
	if tag == "" || digest == "" {
		return "", "", errors.New("it has no image")
	}
	image, _, _ := strings.Cut(tag, byTag)
	if !bytes.Equal(cache[tag], cache[image+byDigest+digestFile+digest]) {
		return "", "", errors.New("its tag is of another image")
	}
	return tag, digest, nil
}

func (c *comparison) manifest(a, b map[string][]byte, manifestA, manifestB []byte, used map[string]bool) error {
	var mine, theirs map[string]any
	if err := errors.Join(json.Unmarshal(manifestA, &mine), json.Unmarshal(manifestB, &theirs)); err != nil {
		return fmt.Errorf("its manifest: %w", err)
	}
	layersA, okA := mine["layers"].([]any)
	layersB, okB := theirs["layers"].([]any)
	if !okA || !okB || len(layersA) != len(layersB) {
		return errors.New("its manifest has other layers")
	}
	// What the digests are of is compared, and then, without them, the rest.
	var diffsA, diffsB []any
	for i := range layersA {
		layerA, err := blob(a, layersA[i], used)
		if err != nil {
			return err
		}
		layerB, err := blob(b, layersB[i], map[string]bool{})
		if err != nil {
			return err
		}
		diffA, diffB, err := c.layer(layerA, layerB)
		if err != nil {
			return fmt.Errorf("the layer %d of its image: %w", i+1, err)
		}
		diffsA, diffsB = append(diffsA, diffA), append(diffsB, diffB)
	}
	configA, err := blob(a, mine["config"], used)
	if err != nil {
		return err
	}
	configB, err := blob(b, theirs["config"], map[string]bool{})
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(mine, theirs) {
		return errors.New("its manifest differs")
	}
	var settingsA, settingsB map[string]any
	if err := errors.Join(json.Unmarshal(configA, &settingsA), json.Unmarshal(configB, &settingsB)); err != nil {
		return fmt.Errorf("the configuration of its image: %w", err)
	}
	if !takeDiffs(settingsA, diffsA) || !takeDiffs(settingsB, diffsB) {
		return errors.New("the configuration of its image names other layers")
	}
	if !reflect.DeepEqual(settingsA, settingsB) {
		return errors.New("the configuration of its image differs")
	}
	return nil
}

// blob gives what a descriptor is of, and takes the digest and the size out of it.
func blob(cache map[string][]byte, descriptor any, used map[string]bool) ([]byte, error) {
	fields, _ := descriptor.(map[string]any)
	digest, _ := fields["digest"].(string)
	size, _ := fields["size"].(float64)
	name := blobs + strings.Replace(digest, ":", "-", 1)
	content, ok := cache[name]
	if !ok || float64(len(content)) != size {
		return nil, fmt.Errorf("its image lacks %q", digest)
	}
	used[name] = true
	delete(fields, "digest")
	delete(fields, "size")
	return content, nil
}

// takeDiffs checks the digests of the layers in an image's configuration, and takes them out.
func takeDiffs(configuration map[string]any, want []any) bool {
	rootfs, _ := configuration["rootfs"].(map[string]any)
	got, _ := rootfs["diff_ids"].([]any)
	delete(rootfs, "diff_ids")
	return reflect.DeepEqual(got, want)
}

// layer compares two layers file by file, and gives the digest of each without compression.
func (c *comparison) layer(a, b []byte) (string, string, error) {
	plainA, err := gunzip(a)
	if err != nil {
		return "", "", err
	}
	if bytes.Equal(a, b) {
		sum := sha256.Sum256(plainA)
		digest := "sha256:" + hex.EncodeToString(sum[:])
		return digest, digest, nil
	}
	plainB, err := gunzip(b)
	if err != nil {
		return "", "", err
	}
	mine, theirs := tar.NewReader(bytes.NewReader(plainA)), tar.NewReader(bytes.NewReader(plainB))
	for {
		headerA, errA := mine.Next()
		headerB, errB := theirs.Next()
		if errA == io.EOF && errB == io.EOF {
			break
		}
		if errA != nil || errB != nil {
			return "", "", errors.Join(errors.New("it has not as many files"), errA, errB)
		}
		contentA, errA := io.ReadAll(mine)
		contentB, errB := io.ReadAll(theirs)
		if err := errors.Join(errA, errB); err != nil {
			return "", "", err
		}
		if err := c.file(headerA.Name, contentA, contentB); err != nil {
			return "", "", fmt.Errorf("%s: %w", headerA.Name, err)
		}
		headerA.Size, headerB.Size = 0, 0 // A signature is as long as its certificate.
		if !reflect.DeepEqual(headerA, headerB) {
			return "", "", fmt.Errorf("%s: its name, mode or owner differs", headerA.Name)
		}
	}
	sumA, sumB := sha256.Sum256(plainA), sha256.Sum256(plainB)
	return "sha256:" + hex.EncodeToString(sumA[:]), "sha256:" + hex.EncodeToString(sumB[:]), nil
}

func gunzip(data []byte) ([]byte, error) {
	reader, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(reader)
}
