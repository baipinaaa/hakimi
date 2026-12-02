use http::header::{self, HeaderMap, HeaderName};

const SET_COOKIE2: HeaderName = HeaderName::from_static("set-cookie2");

pub(crate) fn strip_response_cookies(headers: &mut HeaderMap) {
    headers.remove(header::SET_COOKIE);
    headers.remove(&SET_COOKIE2);
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    #[test]
    fn response_cookies_are_stripped() {
        let mut headers = HeaderMap::new();
        headers.append(
            header::SET_COOKIE,
            HeaderValue::from_static("session=third-party"),
        );
        headers.append(header::SET_COOKIE, HeaderValue::from_static("pref=relay"));
        headers.insert(SET_COOKIE2, HeaderValue::from_static("legacy=third-party"));
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("image/jpeg"));

        strip_response_cookies(&mut headers);

        assert!(!headers.contains_key(header::SET_COOKIE));
        assert!(!headers.contains_key(SET_COOKIE2));
        assert_eq!(headers[header::CONTENT_TYPE], "image/jpeg");
    }
}
