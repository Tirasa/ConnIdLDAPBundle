/*
 * ====================
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS HEADER.
 *
 * Copyright 2008-2009 Sun Microsystems, Inc. All rights reserved.
 *
 * The contents of this file are subject to the terms of the Common Development
 * and Distribution License("CDDL") (the "License").  You may not use this file
 * except in compliance with the License.
 *
 * You can obtain a copy of the License at
 * http://opensource.org/licenses/cddl1.php
 * See the License for the specific language governing permissions and limitations
 * under the License.
 *
 * When distributing the Covered Code, include this CDDL Header Notice in each file
 * and include the License file at http://opensource.org/licenses/cddl1.php.
 * If applicable, add the following below this CDDL Header, with the fields
 * enclosed by brackets [] replaced by your own identifying information:
 * "Portions Copyrighted [year] [name of copyright owner]"
 * ====================
 * Portions Copyrighted 2011 ConnId.
 */
package net.tirasa.connid.bundles.ldap.commons;

import java.util.Collection;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.ListIterator;
import java.util.Locale;
import java.util.Set;
import javax.naming.InvalidNameException;
import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.directory.Attribute;
import javax.naming.directory.Attributes;
import javax.naming.ldap.LdapName;
import org.identityconnectors.common.StringUtil;
import org.identityconnectors.framework.common.exceptions.ConnectorException;
import org.identityconnectors.framework.common.objects.AttributeDelta;
import org.identityconnectors.framework.common.objects.AttributeDeltaUtil;
import org.identityconnectors.framework.common.objects.Name;

public final class LdapUtil {

    private static final String LDAP_BINARY_OPTION = ";binary";

    private LdapUtil() {
    }

    /**
     * Compares the names of the given LDAP attributes. Deals with null values as a convenience.
     *
     * @param name1 the first attribute name.
     * @param name2 the second attribute name.
     * @return {@code true} if the names of the given LDAP attributes are equal.
     */
    public static boolean attrNameEquals(final String name1, final String name2) {
        if (name1 == null) {
            return name2 == null;
        }
        return name1.equalsIgnoreCase(name2);
    }

    /**
     * Checks whether the attribute has the binary option.
     *
     * @param ldapAttrName the LDAP attribute name.
     * @return {@code true} if the attribute has the binary option, e.g., {@code userCertificate;binary}.
     */
    public static boolean hasBinaryOption(final String ldapAttrName) {
        return ldapAttrName.toLowerCase(Locale.US).endsWith(LDAP_BINARY_OPTION);
    }

    /**
     * Adds the binary option to the attribute if not present already.
     *
     * @param ldapAttrName the LDAP attribute name.
     * @return the LDAP attribute name with the binary option.
     */
    public static String addBinaryOption(final String ldapAttrName) {
        if (!hasBinaryOption(ldapAttrName)) {
            return ldapAttrName + LDAP_BINARY_OPTION;
        }
        return ldapAttrName;
    }

    /**
     * Removes the binary option from the attribute.
     *
     * @param ldapAttrName the LDAP attribute name.
     * @return the LDAP attribute name without the binary option.
     */
    public static String removeBinaryOption(final String ldapAttrName) {
        if (hasBinaryOption(ldapAttrName)) {
            return ldapAttrName.substring(0, ldapAttrName.length() - LDAP_BINARY_OPTION.length());
        }
        return ldapAttrName;
    }

    /**
     * Returns the value of the given LDAP attribute cast to a String.
     *
     * @param ldapAttrs the LDAP attributes.
     * @param ldapAttrName the LDAP attribute name.
     * @return the attribute value cast to a String, or {@code null} if not found.
     */
    public static String getStringAttrValue(final Attributes ldapAttrs, final String ldapAttrName) {
        Attribute attr = ldapAttrs.get(ldapAttrName);
        if (attr != null) {
            try {
                return (String) attr.get();
            } catch (NamingException e) {
                throw new ConnectorException(e);
            }
        }
        return null;
    }

    /**
     * Returns the <b>case insensitive</b> set of values of the given LDAP attribute cast to a String.
     *
     * @param ldapAttrs the LDAP attributes.
     * @param ldapAttrName the LDAP attribute name.
     * @return the set of attribute values cast to a String.
     */
    public static Set<String> getStringAttrValues(final Attributes ldapAttrs, final String ldapAttrName) {
        Set<String> result = new HashSet<>();
        addStringAttrValues(ldapAttrs, ldapAttrName, result);
        return result;
    }

    public static void addStringAttrValues(
            final Attributes ldapAttrs,
            final String ldapAttrName,
            final Set<String> toSet) {
        Attribute attr = ldapAttrs.get(ldapAttrName);
        if (attr == null) {
            return;
        }
        try {
            NamingEnumeration<?> attrEnum = attr.getAll();
            while (attrEnum.hasMore()) {
                toSet.add((String) attrEnum.next());
            }
        } catch (NamingException e) {
            throw new ConnectorException(e);
        }
    }

    /**
     * Escapes the given attribute value to the given {@code StringBuilder}.
     *
     * @param value the attribute value to escape.
     * @param toBuilder the builder to append the escaped value to.
     * @return {@code true} iff anything was written to the builder.
     */
    public static boolean escapeAttrValue(final Object value, final StringBuilder toBuilder) {
        if (value == null) {
            return false;
        }
        if (value instanceof byte[] bytes) {
            return escapeByteArrayAttrValue(bytes, toBuilder);
        } else {
            return escapeStringAttrValue(value.toString(), toBuilder);
        }
    }

    private static boolean escapeByteArrayAttrValue(final byte[] bytes, final StringBuilder toBuilder) {
        if (bytes.length == 0) {
            return false;
        }
        for (byte b : bytes) {
            toBuilder.append('\\');
            String hex = Integer.toHexString(b & 0xff); // Make a negative byte positive.
            if (hex.length() < 2) {
                toBuilder.append('0');
            }
            toBuilder.append(hex);
        }
        return true;
    }

    private static boolean escapeStringAttrValue(final String string, final StringBuilder toBuilder) {
        if (StringUtil.isEmpty(string)) {
            return false;
        }
        for (int i = 0; i < string.length(); i++) {
            char ch = string.charAt(i);
            switch (ch) {
                case '*':
                    toBuilder.append("\\2a");
                    break;
                case '(':
                    toBuilder.append("\\28");
                    break;
                case ')':
                    toBuilder.append("\\29");
                    break;
                case '\\':
                    toBuilder.append("\\5c");
                    break;
                case '\0':
                    toBuilder.append("\\00");
                    break;
                default:
                    toBuilder.append(ch);
            }
        }
        return true;
    }

    public static LdapName quietCreateLdapName(final String ldapName) {
        try {
            return new LdapName(ldapName);
        } catch (InvalidNameException e) {
            throw new ConnectorException(e);
        }
    }

    public static boolean isUnderContexts(final LdapName entry, final List<LdapName> contexts) {
        for (LdapName context : contexts) {
            if (entry.startsWith(context)) {
                return true;
            }
        }
        return false;
    }

    public static String getDNAttributeName(final Name entry) {
        try {
            LdapName name = new LdapName(entry.getNameValue());
            return name.getRdn(name.size() - 1).getType();
        } catch (InvalidNameException ex) {
            throw new ConnectorException(ex);
        }
    }

    public static String getDNAttributeName(final AttributeDelta entry) {
        try {
            LdapName name = new LdapName(AttributeDeltaUtil.getStringValue(entry));
            return name.getRdn(name.size() - 1).getType();
        } catch (InvalidNameException ex) {
            throw new ConnectorException(ex);
        }
    }

    public static String[] nullAsEmpty(final String[] array) {
        if (array == null) {
            return new String[0];
        }
        return array;
    }

    @SuppressWarnings({ "unchecked", "rawtypes" })
    public static <T> List<T> checkedListByFilter(final List list, final Class<T> clazz) {
        return new CheckedListByFilter<>(list, clazz);
    }

    @SuppressWarnings({ "unchecked", "rawtypes" })
    private static final class CheckedListByFilter<E> implements List<E> {

        private final List list;

        private final Class<E> clazz;

        CheckedListByFilter(final List list, final Class<E> clazz) {
            this.clazz = clazz;
            this.list = list;
        }

        private E cast(final Object o) {
            return clazz.cast(o);
        }

        @Override
        public boolean add(final E o) {
            return list.add(o);
        }

        @Override
        public void add(final int index, final E element) {
            list.add(index, element);
        }

        @Override
        public boolean addAll(final Collection<? extends E> c) {
            return list.addAll(c);
        }

        @Override
        public boolean addAll(final int index, final Collection<? extends E> c) {
            return list.addAll(index, c);
        }

        @Override
        public void clear() {
            list.clear();
        }

        @Override
        public boolean contains(final Object o) {
            return list.contains(o);
        }

        @Override
        public boolean containsAll(final Collection<?> c) {
            return list.containsAll(c);
        }

        @Override
        public E get(final int index) {
            return cast(list.get(index));
        }

        @Override
        public int indexOf(final Object o) {
            return list.indexOf(o);
        }

        @Override
        public boolean isEmpty() {
            return list.isEmpty();
        }

        @Override
        public Iterator<E> iterator() {
            return new Itr(list.iterator());
        }

        @Override
        public int lastIndexOf(final Object o) {
            return list.lastIndexOf(o);
        }

        @Override
        public ListIterator<E> listIterator() {
            return new ListItr(list.listIterator());
        }

        @Override
        public ListIterator<E> listIterator(final int index) {
            return new ListItr(list.listIterator(index));
        }

        @Override
        public boolean remove(final Object o) {
            return list.remove(o);
        }

        @Override
        public E remove(final int index) {
            return cast(list.remove(index));
        }

        @Override
        public boolean removeAll(final Collection<?> c) {
            return list.removeAll(c);
        }

        @Override
        public boolean retainAll(final Collection<?> c) {
            return list.retainAll(c);
        }

        @Override
        public E set(final int index, final E element) {
            return cast(list.set(index, element));
        }

        @Override
        public int size() {
            return list.size();
        }

        @Override
        public List<E> subList(final int fromIndex, final int toIndex) {
            return list.subList(fromIndex, toIndex);
        }

        @Override
        public Object[] toArray() {
            return list.toArray();
        }

        @Override
        public <T> T[] toArray(final T[] a) {
            Object[] result = list.toArray(a);
            for (Object o : result) {
                cast(o);
            }
            return (T[]) result;
        }

        @Override
        public boolean equals(final Object obj) {
            return list.equals(obj);
        }

        @Override
        public int hashCode() {
            return list.hashCode();
        }

        @Override
        public String toString() {
            return list.toString();
        }

        private final class Itr implements Iterator<E> {

            private final Iterator iter;

            Itr(final Iterator iter) {
                this.iter = iter;
            }

            @Override
            public boolean hasNext() {
                return iter.hasNext();
            }

            @Override
            public E next() {
                return cast(iter.next());
            }

            @Override
            public void remove() {
                iter.remove();
            }

            @Override
            public boolean equals(final Object obj) {
                return iter.equals(obj);
            }

            @Override
            public int hashCode() {
                return iter.hashCode();
            }

            @Override
            public String toString() {
                return iter.toString();
            }
        }

        private final class ListItr implements ListIterator<E> {

            private final ListIterator iter;

            ListItr(final ListIterator iter) {
                this.iter = iter;
            }

            @Override
            public void add(final E o) {
                iter.add(o);
            }

            @Override
            public boolean hasNext() {
                return iter.hasNext();
            }

            @Override
            public boolean hasPrevious() {
                return iter.hasPrevious();
            }

            @Override
            public E next() {
                return cast(iter.next());
            }

            @Override
            public int nextIndex() {
                return iter.nextIndex();
            }

            @Override
            public E previous() {
                return cast(iter.previous());
            }

            @Override
            public int previousIndex() {
                return iter.previousIndex();
            }

            @Override
            public void remove() {
                iter.remove();
            }

            @Override
            public void set(final E o) {
                iter.set(o);
            }

            @Override
            public boolean equals(final Object obj) {
                return iter.equals(obj);
            }

            @Override
            public int hashCode() {
                return iter.hashCode();
            }

            @Override
            public String toString() {
                return iter.toString();
            }
        }
    }
}
