const index = {
    'countryName': 'C',
    'stateOrProvinceName': 'ST',
    'localityName': 'L',
    'postalCode': 'postalCode',
    'streetAddress': 'street',
    'organizationName': 'O',
    'organizationalUnitName': 'OU',
    'commonName': 'CN',
    'emailAddress': 'emailAddress',
    'jurisdictionLocalityName': 'jurisdictionL',
    'jurisdictionStateOrProvinceName': 'jurisdictionST',
    'jurisdictionCountryName': 'jurisdictionC',
    'serialNumber': 'serialNumber',
    'businessCategory': 'businessCategory',
    'domainComponent': 'DC',
    'surname': 'SN',
    'title': 'title',
    'givenName': 'GN',
    'UID': 'UID',
    'initials': 'initials',
    'generationQualifier': 'generationQualifier',
    'dnQualifier': 'dnQualifier',
    'pseudonym': 'pseudonym',
    'organizationIdentifier': 'organizationIdentifier',
    'unstructuredName': 'unstructuredName',
    'unstructuredAddress': 'unstructuredAddress'
}

//the attributes of a subject as [{type, value}], in the order -subj gives them to OpenSSL: an ordered list
//[{type, value}] (as from getSubjectList) in its own order, an object in the order of its keys; null, undefined
//and false are no attributes; false when a value is not a string or, in an object, a list of strings
const getAttributes = function(subjectobj) {
    var attributes = [];
    if(subjectobj === null || subjectobj === undefined || subjectobj === false) {
        return attributes;
    }
    if(Array.isArray(subjectobj)) {
        for(let i = 0; i <= subjectobj.length - 1; i++) {
            if(!subjectobj[i] || !index.hasOwnProperty(subjectobj[i].type) || typeof(subjectobj[i].value) != 'string') {
                return false;
            }
            attributes.push({type: subjectobj[i].type, value: subjectobj[i].value});
        }
        return attributes;
    }
    if(typeof(subjectobj) != 'object') {
        return false;
    }
    var keys = Object.keys(subjectobj);
    for(let i = 0; i <= keys.length - 1; i++) {
        var values = typeof(subjectobj[keys[i]]) == 'string' ? [subjectobj[keys[i]]] : subjectobj[keys[i]];
        if(!Array.isArray(values) || !values.every(function(value) { return typeof(value) == 'string'; })) {
            return false;
        }
        for(let j = 0; j <= values.length - 1; j++) {
            attributes.push({type: keys[i], value: values[j]});
        }
    }
    return attributes;
}

const getDistinguishedName = function(subjectobj) {
    //-subj treats '/' and '+' as separators and '\\' as an escape; spaces are escaped because the
    //command is split on unescaped spaces before it runs
    const escapeValue = function(value) {
        return value.replace(/[\\\/+]/g, '\\$&').split(' ').join('\\ ');
    }

    var attributes = getAttributes(subjectobj);
    if(attributes === false) {
        return false;
    }
    let dn = attributes.map(function(attribute) {
        return '/' + index[attribute.type] + '=' + escapeValue(attribute.value);
    });
    //no attributes is an empty subject
    if(dn.length == 0) {
        dn.push('/');
    }
    //a trailing backslash would escape the space before the next option; OpenSSL ignores a final '/'
    if(dn.length > 0 && dn[dn.length - 1].charAt(dn[dn.length - 1].length - 1) == '\\') {
        dn.push('/');
    }
    return dn.join('');
}

getDistinguishedName.attributes = getAttributes;

module.exports = getDistinguishedName;